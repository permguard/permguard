// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! `audit verify --directory <dir> [--keys <file>] [--checkpoint <file>]` over the Host's trails
//! (WP-3.7, owner decisions of 2026-10-11).
//!
//! | Check       | What fails                                                                        |
//! | ----------- | --------------------------------------------------------------------------------- |
//! | chain       | a record out of sequence, one that does not chain to the record before it         |
//! | start       | a first record kept that neither starts the chain nor follows an anchored seal     |
//! | checkpoints | a signature by no key of the set, a broken `previous_checkpoint` chain, a range or |
//! |             | head that is not the records', a sealed day that changed, a checkpoint signed by  |
//! |             | a revoked key that no later checkpoint by a key not revoked chains over           |
//! | anchor      | a checkpoint it names that the trail lacks or that is not the seal of `through`    |
//! | coverage    | an ended day left unsealed, a sealed day whose file is gone                       |
//! | held        | a checkpoint kept outside the volume that the trail no longer leads to and from    |
//! | whole       | a trail the volume's index names and the volume lacks, one a Host found deleted    |
//! |             | whole, a `security:host` trail missing beside a Host identity (BUG-0156)          |
//!
//! The keys are the `host.operations` public keys kept apart from the volume (`--keys`, the output
//! of `keys export`); without them the keys the volume holds are used, its own ring and every ring
//! an identity reset retired, and the report says it is not independent and which ring signed each
//! trail's checkpoints (BUG-0107). Keys kept apart from before a reset must include the retired
//! ring's: `keys export --directory host/keys/retired/<host_id>/host.operations`. A checkpoint
//! signed by a key revoked since stands, as a warning, when a later checkpoint by a key that is not
//! revoked chains over it (owner decision of 2026-10-11, after the review). Every day before a
//! trail's last day file has ended, and the Host seals it before it writes the next one, so one
//! left unsealed fails; only the last day is reported as unsealed, and only while it is today or a
//! checkpoint up to its last record (one a stopping Host takes) covers it. Nothing here writes to
//! the volume; a witness's co-signature is reported present or absent, never verified, since no
//! witness key is kept here.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use permguard_objects::digest::Digest;

use crate::storage::{Dir, StorageError};

use super::checkpoint::{
    Anchor, Checkpoint, Keys, envelope_digest, no_checkpoint, ordered, parse_name, read_unverified,
    silent_at, witness_name,
};
use super::record::{TrailMeta, genesis};
use super::trail::{self, CHECKPOINTS, META};
use super::{Class, DIRECTORY, TRAILS};

/// The most problems, or warnings, one trail's report lists; the rest are counted.
const MAX_PROBLEMS: usize = 20;
/// The most checkpoints without a co-signature a report names.
const MAX_UNWITNESSED: usize = 10;

/// What verifying one trail found.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TrailReport {
    pub class: String,
    pub resource: String,
    pub records: u64,
    pub first_seq: Option<u64>,
    pub last_seq: Option<u64>,
    pub checkpoints: usize,
    /// How many checkpoints carry a witness's co-signature, present and not verified.
    pub witnessed: usize,
    /// The checkpoints without one, when a witness co-signed any.
    pub unwitnessed: Vec<String>,
    /// The newest day a seal closed.
    pub sealed_through: Option<String>,
    /// The trail's last day, when no seal covers it yet.
    pub unsealed: Vec<String>,
    pub anchor: Option<Anchor>,
    /// The checkpoint kept outside the volume the trail was verified from, and up to which
    /// record.
    pub held: Option<String>,
    pub warnings: Vec<String>,
    pub problems: Vec<String>,
    /// Problems beyond [`MAX_PROBLEMS`], counted.
    pub more_problems: usize,
    /// The keys that signed the checkpoints verified, each once, with the ring it came from when
    /// the volume's keys were read: this Host's, or one an identity reset retired (BUG-0107).
    pub signed_by: Vec<String>,
    /// The last record a verified checkpoint signs; the records after it are held by the hash
    /// chain alone (BUG-0081).
    pub signed_through: Option<u64>,
}

impl TrailReport {
    fn problem(&mut self, problem: impl Into<String>) {
        if self.problems.len() < MAX_PROBLEMS {
            self.problems.push(problem.into());
        } else {
            self.more_problems += 1;
        }
    }

    fn warning(&mut self, warning: impl Into<String>) {
        if self.warnings.len() < MAX_PROBLEMS {
            self.warnings.push(warning.into());
        }
    }
}

/// What verifying every trail found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    /// Whether the keys came from outside the volume.
    pub independent: bool,
    pub trails: Vec<TrailReport>,
    /// The legacy JSON-lines chain, when the directory or the volume holds one (WP-3.8).
    pub legacy: Option<LegacyReport>,
    /// What concerns the volume rather than one trail: a volume that keeps no index of its trails
    /// (BUG-0156).
    pub warnings: Vec<String>,
}

/// What verifying the legacy JSON-lines chain found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegacyReport {
    pub directory: String,
    /// Its verification, or the problem that stopped it.
    pub outcome: Result<super::jsonl::Verification, String>,
}

impl LegacyReport {
    fn render(&self, out: &mut String) {
        match &self.outcome {
            Ok(verified) => {
                let signed = verified
                    .seals
                    .iter()
                    .filter(|seal| {
                        matches!(seal.signature, super::jsonl::SealSignature::Verified { .. })
                    })
                    .count();
                let _ = writeln!(
                    out,
                    "legacy chain {} ok: {} records over {} days{}, {} seals, {signed} with a \
                     verified signature",
                    self.directory,
                    verified.records,
                    verified.days,
                    verified
                        .first_seq
                        .map(|first| format!(" from record {first}"))
                        .unwrap_or_default(),
                    verified.seals.len()
                );
                for warning in &verified.warnings {
                    let _ = writeln!(out, "  ! {warning}");
                }
            }
            Err(problem) => {
                let _ = writeln!(out, "legacy chain {} FAILED", self.directory);
                let _ = writeln!(out, "  - {problem}");
            }
        }
    }
}

impl Report {
    /// Whether every trail verified.
    pub fn sound(&self) -> bool {
        self.trails.iter().all(|trail| trail.problems.is_empty())
            && self
                .legacy
                .as_ref()
                .is_none_or(|legacy| legacy.outcome.is_ok())
    }

    /// The report as `audit verify` prints it.
    pub fn render(&self) -> String {
        let mut out = String::new();
        // Keys are only as independent as the signatures checked with them (BUG-0081).
        let checked = self.trails.iter().any(|trail| trail.checkpoints > 0);
        let _ = writeln!(
            out,
            "keys: {}",
            if self.independent && !checked {
                "independent (--keys), yet no checkpoint was signed: no signature was checked \
                 against them"
            } else if self.independent {
                "independent (--keys)"
            } else {
                "the volume's own: not independent; pass --keys with the `host.operations` keys \
                 kept apart"
            }
        );
        for warning in &self.warnings {
            let _ = writeln!(out, "! {warning}");
        }
        for trail in &self.trails {
            let range = match (trail.first_seq, trail.last_seq) {
                (Some(first), Some(last)) => format!("records {first}..={last}"),
                _ => "no records".to_owned(),
            };
            let _ = writeln!(
                out,
                "{}:{} {}: {range} ({}), {} checkpoints, sealed through {}{}{}{}",
                trail.class,
                trail.resource,
                if trail.problems.is_empty() {
                    "ok"
                } else {
                    "FAILED"
                },
                trail.records,
                trail.checkpoints,
                trail.sealed_through.as_deref().unwrap_or("nothing"),
                trail
                    .anchor
                    .as_ref()
                    .map(|anchor| format!(
                        ", records below {} deleted through {}",
                        anchor.low_watermark, anchor.through
                    ))
                    .unwrap_or_default(),
                if trail.unsealed.is_empty() {
                    String::new()
                } else {
                    format!(", unsealed: {}", trail.unsealed.join(" "))
                },
                trail
                    .held
                    .as_ref()
                    .map(|held| format!(", verified from the checkpoint held: {held}"))
                    .unwrap_or_default()
            );
            if !trail.signed_by.is_empty() {
                let _ = writeln!(out, "  signed by: {}", trail.signed_by.join(", "));
            }
            if let Some(last) = trail.last_seq {
                let first = trail
                    .signed_through
                    .map_or(trail.first_seq.unwrap_or(0), |signed| signed + 1);
                if first <= last {
                    let _ = writeln!(
                        out,
                        "  ! records {first}..={last} are held by the hash chain alone, signed by \
                         no checkpoint yet: `permguard host audit checkpoint` signs them"
                    );
                }
            }
            if trail.witnessed > 0 {
                let _ = writeln!(
                    out,
                    "  witness: {} of {} checkpoints co-signed (present, not verified){}",
                    trail.witnessed,
                    trail.checkpoints,
                    if trail.unwitnessed.is_empty() {
                        String::new()
                    } else {
                        format!("; not co-signed: {}", trail.unwitnessed.join(" "))
                    }
                );
            }
            for warning in &trail.warnings {
                let _ = writeln!(out, "  ! {warning}");
            }
            for problem in &trail.problems {
                let _ = writeln!(out, "  - {problem}");
            }
            if trail.more_problems > 0 {
                let _ = writeln!(out, "  - and {} more", trail.more_problems);
            }
        }
        if let Some(legacy) = &self.legacy {
            legacy.render(&mut out);
        }
        let failed = self
            .trails
            .iter()
            .filter(|trail| !trail.problems.is_empty())
            .count();
        let _ = write!(
            out,
            "{} trails verified, {failed} failed{}",
            self.trails.len(),
            match &self.legacy {
                None => "",
                Some(LegacyReport { outcome: Ok(_), .. }) => "; legacy chain verified",
                Some(LegacyReport {
                    outcome: Err(_), ..
                }) => "; legacy chain FAILED",
            }
        );
        out
    }
}

/// Verifies the trails below `directory`, a Host volume or one of its `trails` directories, with
/// the key document at `keys` or, without it, the volume's `host.operations` keys; the trail the
/// checkpoint envelope at `held` names is verified from it as well. A volume's trails are the
/// Host's own, `host/audit/trails`, and each space's, `spaces/<plane_id>/audit/trails`, every one
/// sealed with the Host's keys. A directory holding no trail is refused.
pub fn verify_directory(
    directory: &Path,
    keys: Option<&Path>,
    held: Option<&Path>,
) -> Result<Report, String> {
    // A legacy JSON-lines directory named directly is verified alone, with the keys of the
    // volume it lies in when `--keys` names none.
    if super::jsonl::holds_chain(directory) {
        let (keys, independent) = match keys {
            Some(path) => (keys_from(path)?, true),
            None => {
                let host = host_above(directory).ok_or_else(|| {
                    format!(
                        "{} lies in no Host volume publishing `host.operations` keys; pass --keys \
                         with the keys kept apart",
                        directory.display()
                    )
                })?;
                (volume_keys(&host)?, false)
            }
        };
        if held.is_some() {
            return Err(
                "--checkpoint verifies a Host trail; the directory holds the legacy chain"
                    .to_owned(),
            );
        }
        return Ok(Report {
            independent,
            trails: Vec::new(),
            warnings: Vec::new(),
            legacy: Some(LegacyReport {
                directory: directory.display().to_string(),
                outcome: super::jsonl::verify(directory, Some(&keys)),
            }),
        });
    }
    let host_audit = directory.join("host").join(DIRECTORY);
    let (audits, host) = if host_audit.join(TRAILS).is_dir() {
        (volume_audits(directory)?, directory.join("host"))
    } else {
        // A `trails` directory named alone: the Host's, or a space's below `spaces/<plane_id>/`.
        let audit = directory
            .parent()
            .map_or_else(|| PathBuf::from("."), Path::to_path_buf);
        let host = host_above(directory).unwrap_or_else(|| {
            audit
                .parent()
                .map_or_else(|| PathBuf::from("."), Path::to_path_buf)
        });
        (vec![audit], host)
    };
    let (keys, independent) = match keys {
        Some(path) => (keys_from(path)?, true),
        None => (volume_keys(&host)?, false),
    };
    let mut reports = Vec::new();
    let mut warnings = Vec::new();
    let mut roots = Vec::new();
    for audit in &audits {
        let trails = if audits.len() == 1 && !audit.join(TRAILS).is_dir() {
            directory.to_path_buf()
        } else {
            audit.join(TRAILS)
        };
        let dir = Dir::open(&trails).map_err(|error| error.to_string())?;
        let mut found = verify_trails(&dir, &keys).map_err(|error| error.to_string())?;
        warnings.extend(indexed_trails(audit, &mut found));
        reports.extend(found);
        roots.push(dir);
    }
    provisioned_trail(&host, &mut reports);
    // The legacy chain the volume migrated, beside its trails.
    let migrated = host.join(DIRECTORY).join(super::jsonl::DIRECTORY);
    let legacy = super::jsonl::holds_chain(&migrated).then(|| LegacyReport {
        directory: migrated.display().to_string(),
        outcome: super::jsonl::verify(&migrated, Some(&keys)),
    });
    if reports.is_empty() && legacy.is_none() {
        return Err(format!(
            "{} holds no audit trail: name a Host volume or its `host/audit/trails`",
            directory.display()
        ));
    }
    if let Some(path) = held {
        let envelope =
            std::fs::read(path).map_err(|error| format!("reading {}: {error}", path.display()))?;
        let checkpoint = read_unverified(&envelope)
            .map_err(|error| format!("{} is not a checkpoint: {error}", path.display()))?;
        let (class, resource) = checkpoint
            .trail
            .split_once(':')
            .ok_or_else(|| format!("the checkpoint held names the trail `{}`", checkpoint.trail))?;
        let report = reports
            .iter_mut()
            .find(|report| report.class == class && report.resource == resource)
            .ok_or_else(|| {
                format!(
                    "the checkpoint held names the trail `{}`, which {} does not hold",
                    checkpoint.trail,
                    directory.display()
                )
            })?;
        let digest = trail::resource_digest(resource);
        let trail_dir = roots
            .iter()
            .find_map(|dir| {
                dir.subdir(class, false)
                    .and_then(|class_dir| class_dir.subdir(&digest, false))
                    .ok()
            })
            .ok_or_else(|| format!("the trail `{}` is not found", checkpoint.trail))?;
        match verify_from(&trail_dir, &envelope) {
            Ok(last) => {
                report.held = Some(format!(
                    "{} up to record {}, chained to record {last}",
                    checkpoint.period, checkpoint.last_seq
                ));
            }
            Err(error) => report.problem(format!("from the checkpoint held: {error}")),
        }
    }
    Ok(Report {
        independent,
        trails: reports,
        legacy,
        warnings,
    })
}

/// The audit directories of the volume at `root`: the Host's own, `host/audit`, then each space's
/// that holds trails, `spaces/<plane_id>/audit`, by plane id.
fn volume_audits(root: &Path) -> Result<Vec<PathBuf>, String> {
    let mut audits = vec![root.join("host").join(DIRECTORY)];
    let spaces = root.join(crate::spaces::DIRECTORY);
    if spaces.is_dir() {
        let mut held: Vec<PathBuf> = std::fs::read_dir(&spaces)
            .map_err(|error| format!("reading {}: {error}", spaces.display()))?
            .flatten()
            .map(|entry| entry.path().join(DIRECTORY))
            .filter(|audit| audit.join(TRAILS).is_dir())
            .collect();
        held.sort();
        audits.extend(held);
    }
    Ok(audits)
}

/// Adds to `reports`, the trails of the audit directory `audit`, what the trails present cannot
/// say about themselves (BUG-0156): a trail its index names and the volume no longer holds, and a
/// trail a Host found deleted whole. Answers the warnings about the directory itself.
fn indexed_trails(audit: &Path, reports: &mut Vec<TrailReport>) -> Vec<String> {
    let mut warnings = Vec::new();
    let index_path = audit.join(super::index::DIRECTORY);
    let entries = if index_path.is_dir() {
        Dir::open(&index_path)
            .and_then(|dir| super::index::entries(&dir))
            .map_err(|error| error.to_string())
    } else {
        Ok(Vec::new())
    };
    match entries {
        Err(error) => warnings.push(format!(
            "the index of the volume's trails does not read ({error}): a trail deleted whole \
             would go unnoticed"
        )),
        Ok(entries) if entries.is_empty() && !reports.is_empty() => warnings.push(
            "the volume keeps no index of its trails: a trail deleted whole would go unnoticed \
             (a Host of this build writes it as it starts)"
                .to_owned(),
        ),
        Ok(entries) => {
            for entry in entries {
                let resource = match &entry.resource {
                    Ok(resource) => resource.clone(),
                    Err(_) => entry.digest.clone(),
                };
                let at = reports.iter().position(|report| {
                    report.class == entry.class.as_str()
                        && (report.resource == resource
                            || trail::resource_digest(&report.resource) == entry.digest)
                });
                let at = at.unwrap_or_else(|| {
                    let mut report = TrailReport {
                        class: entry.class.as_str().to_owned(),
                        resource: resource.clone(),
                        ..TrailReport::default()
                    };
                    report.problem(
                        "the volume's index names this trail and the volume no longer holds it: \
                         it was deleted whole, with its records and checkpoints",
                    );
                    reports.push(report);
                    reports.len() - 1
                });
                let report = &mut reports[at];
                if let Err(error) = &entry.resource {
                    report.problem(format!("the volume's index entry for this trail: {error}"));
                }
                if let Some(day) = &entry.lost {
                    report.problem(format!(
                        "a Host found this trail deleted whole on {day}; what it recorded before \
                         is gone"
                    ));
                }
            }
        }
    }
    warnings
}

/// Adds to `reports` the `security:host` trail missing from a volume, whose `host/` directory is
/// `host`, with a Host identity: its provisioning is that trail's first record.
fn provisioned_trail(host: &Path, reports: &mut Vec<TrailReport>) {
    let provisioned = host
        .join(crate::identity::DIRECTORY)
        .join(crate::identity::INIT)
        .is_file();
    if provisioned
        && !reports.iter().any(|report| {
            report.class == Class::Security.as_str() && report.resource == super::HOST
        })
    {
        let mut report = TrailReport {
            class: Class::Security.as_str().to_owned(),
            resource: super::HOST.to_owned(),
            ..TrailReport::default()
        };
        report.problem(
            "the volume holds a Host identity, and the trail that records its provisioning is gone",
        );
        reports.push(report);
    }
}

/// The key document at `path`.
fn keys_from(path: &Path) -> Result<Keys, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|error| format!("reading {}: {error}", path.display()))?;
    Keys::from_document(&text)
}

/// The `host.operations` keys the volume whose `host/` directory is `host` holds: its own ring,
/// and every ring an identity reset retired under `keys/retired/<host_id>/`, whose keys signed the
/// checkpoints sealed before it (BUG-0107).
pub fn volume_keys(host: &Path) -> Result<Keys, String> {
    let keys_dir = host.join(crate::keys::ring::DIRECTORY);
    let mut keys = Keys::default();
    let mut unread = Vec::new();
    match crate::keys::ring::export(&keys_dir.join(crate::keys::ring::set_of(
        crate::keys::ring::HOST_OPERATIONS,
    ))) {
        Ok(text) => keys.absorb(Keys::from_document(&text)?, "this Host's ring"),
        Err(error) => unread.push(error.to_string()),
    }
    let retired = keys_dir.join(crate::keys::ring::RETIRED);
    let mut hosts: Vec<_> = std::fs::read_dir(&retired)
        .map(|entries| {
            entries
                .flatten()
                .filter(|entry| entry.path().is_dir())
                .map(|entry| entry.file_name().to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_default();
    hosts.sort();
    for host_id in hosts {
        let ring = retired
            .join(&host_id)
            .join(crate::keys::ring::HOST_OPERATIONS);
        if !ring.is_dir() {
            continue;
        }
        let text = crate::keys::ring::export(&ring)
            .map_err(|error| format!("the ring retired with host {host_id}: {error}"))?;
        keys.absorb(
            Keys::from_document(&text)?,
            &format!("the ring retired with host {host_id}"),
        );
    }
    if keys.is_empty() {
        return Err(format!(
            "the volume publishes no `host.operations` keys ({}); pass --keys with the keys kept \
             apart",
            unread.join("; ")
        ));
    }
    Ok(keys)
}

/// The `host/` directory of the volume `directory` lies in, when it publishes `host.operations`
/// keys.
fn host_above(directory: &Path) -> Option<PathBuf> {
    let ring = |host: &Path| {
        host.join(crate::keys::ring::DIRECTORY)
            .join(crate::keys::ring::set_of(
                crate::keys::ring::HOST_OPERATIONS,
            ))
            .is_dir()
    };
    directory.ancestors().find_map(|ancestor| {
        let host = ancestor.join(crate::storage::volume::HOST);
        if ring(&host) {
            Some(host)
        } else if ancestor
            .file_name()
            .is_some_and(|name| name == crate::storage::volume::HOST)
            && ring(ancestor)
        {
            Some(ancestor.to_path_buf())
        } else {
            None
        }
    })
}

/// The current UTC day as a trail's periods name it, by this machine's clock.
fn today() -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or_default();
    trail::period_of(&trail::day_name(now))
}

/// Verifies every trail below `trails`, today being this machine's current UTC day.
pub fn verify_trails(trails: &Dir, keys: &Keys) -> Result<Vec<TrailReport>, StorageError> {
    verify_trails_on(trails, keys, &today())
}

/// Verifies every trail below `trails` as of the UTC day `today` (`YYYY-MM-DD`): a day before it
/// has ended.
pub fn verify_trails_on(
    trails: &Dir,
    keys: &Keys,
    today: &str,
) -> Result<Vec<TrailReport>, StorageError> {
    let mut reports = Vec::new();
    let mut classes = trails.subdirs()?;
    classes.sort();
    for class_name in classes {
        let Some(class) = Class::parse(&class_name) else {
            reports.push(TrailReport {
                class: class_name.clone(),
                problems: vec![format!("`{class_name}` is not an audit class")],
                ..TrailReport::default()
            });
            continue;
        };
        let class_dir = trails.subdir(&class_name, false)?;
        let mut digests = class_dir.subdirs()?;
        digests.sort();
        for digest in digests {
            let dir = class_dir.subdir(&digest, false)?;
            reports.push(verify_trail_on(&dir, class, &digest, keys, today));
        }
    }
    Ok(reports)
}

/// Verifies the trail in `dir`, of `class`, kept under the resource digest `digest`.
pub fn verify_trail(dir: &Dir, class: Class, digest: &str, keys: &Keys) -> TrailReport {
    verify_trail_on(dir, class, digest, keys, &today())
}

/// Verifies the trail in `dir` as of the UTC day `today` (`YYYY-MM-DD`).
pub fn verify_trail_on(
    dir: &Dir,
    class: Class,
    digest: &str,
    keys: &Keys,
    today: &str,
) -> TrailReport {
    let mut report = TrailReport {
        class: class.as_str().to_owned(),
        ..TrailReport::default()
    };
    if let Err(problem) = check(dir, class, digest, keys, today, &mut report) {
        report.problem(problem);
    }
    report
}

/// What a record names of where it is shipped and what seals it (`req1-iam-community.md` Audit
/// Plane, Bound): the `host.operations` key set, at an epoch no later than the one of the first
/// checkpoint that covers it; and, once a record of the trail named its Audit Plane, every later
/// one names one too.
fn bound(
    record: &super::record::AuditRecord,
    verified: &[Verified],
    named_audit_plane: &mut bool,
    report: &mut TrailReport,
) {
    match (&record.audit_plane, *named_audit_plane) {
        (Some(_), _) => *named_audit_plane = true,
        (None, true) => report.problem(format!(
            "record {} names no Audit Plane, after a record of the trail named one",
            record.seq
        )),
        (None, false) => {}
    }
    let Some(key) = &record.key else {
        return;
    };
    if key.purpose != crate::keys::ring::HOST_OPERATIONS {
        report.problem(format!(
            "record {} names the key purpose `{}`, and its trail is sealed under `{}`",
            record.seq,
            key.purpose,
            crate::keys::ring::HOST_OPERATIONS
        ));
    }
    if let Some(sealing) = verified
        .iter()
        .find(|entry| entry.checkpoint.last_seq >= record.seq)
        && sealing.checkpoint.key_set_epoch < key.epoch
    {
        report.problem(format!(
            "record {} names the key epoch {}, after the epoch {} of {}, which seals it",
            record.seq, key.epoch, sealing.checkpoint.key_set_epoch, sealing.file
        ));
    }
}

/// One checkpoint whose signature verified.
struct Verified {
    file: String,
    checkpoint: Checkpoint,
    digest: Digest,
    kid: String,
    revoked: bool,
}

fn check(
    dir: &Dir,
    class: Class,
    digest: &str,
    keys: &Keys,
    today: &str,
    report: &mut TrailReport,
) -> Result<(), String> {
    let storage = |error: StorageError| error.to_string();
    let meta = dir
        .read(META)
        .map_err(storage)?
        .ok_or_else(|| format!("{} holds no {META}", dir.path().display()))?;
    let meta = TrailMeta::decode(&meta).map_err(|error| format!("{META}: {error}"))?;
    report.resource = meta.resource.clone();
    if meta.class != class.as_str() {
        report.problem(format!("{META} names the class `{}`", meta.class));
    }
    if trail::resource_digest(&meta.resource) != digest {
        report.problem(format!(
            "{META} names a resource that is not kept under `{digest}`"
        ));
    }
    let name = format!("{}:{}", class.as_str(), meta.resource);

    // The checkpoints, in the order they were sealed, each chained to the one before.
    let held = match dir.subdir(CHECKPOINTS, false) {
        Ok(held) => Some(held),
        Err(StorageError::Io { source, .. }) if source.kind() == std::io::ErrorKind::NotFound => {
            None
        }
        Err(error) => return Err(error.to_string()),
    };
    let names: BTreeSet<String> = match &held {
        Some(held) => held.names().map_err(storage)?.into_iter().collect(),
        None => BTreeSet::new(),
    };
    let mut verified: Vec<Verified> = Vec::new();
    let mut previous = no_checkpoint();
    for file in ordered(names.iter().cloned()) {
        let Some(held) = &held else { break };
        let envelope = held.read(&file).map_err(storage)?.unwrap_or_default();
        let signed = match keys.verify(&envelope) {
            Ok(signed) => signed,
            Err(error) => {
                report.problem(format!(
                    "checkpoint {file}: {error}; the checkpoints after it are not checked"
                ));
                break;
            }
        };
        let checkpoint = signed.checkpoint;
        let Some((period, on_demand)) = parse_name(&file) else {
            continue;
        };
        if checkpoint.trail != name {
            report.problem(format!(
                "checkpoint {file} names the trail `{}`",
                checkpoint.trail
            ));
        }
        if checkpoint.period != period || on_demand.is_some_and(|seq| seq != checkpoint.last_seq) {
            report.problem(format!("checkpoint {file} is not the one its name says"));
        }
        if checkpoint.previous_checkpoint != previous {
            report.problem(format!(
                "checkpoint {file} does not chain to the checkpoint before it"
            ));
        }
        // A silent checkpoint repeats the head the one before it sealed: nothing was recorded
        // between them.
        if silent_at(&file).is_some()
            && verified.last().is_none_or(|before| {
                checkpoint.first_seq != before.checkpoint.last_seq
                    || checkpoint.last_seq != before.checkpoint.last_seq
                    || checkpoint.head_digest != before.checkpoint.head_digest
            })
        {
            report.problem(format!(
                "checkpoint {file} is silent and does not repeat the head of the checkpoint \
                 before it"
            ));
        }
        if verified
            .last()
            .is_some_and(|before| checkpoint.last_seq < before.checkpoint.last_seq)
        {
            report.problem(format!(
                "checkpoint {file} covers less than the checkpoint before it"
            ));
        }
        previous = envelope_digest(&envelope);
        if names.contains(&witness_name(&file)) {
            report.witnessed += 1;
        } else {
            report.unwitnessed.push(file.clone());
        }
        if on_demand.is_none() {
            report.sealed_through = Some(period);
        }
        verified.push(Verified {
            file,
            checkpoint,
            digest: previous.clone(),
            kid: signed.kid,
            revoked: signed.revoked,
        });
    }
    report.checkpoints = verified.len();
    report.signed_through = verified.iter().map(|entry| entry.checkpoint.last_seq).max();
    for entry in &verified {
        let said = match keys.origin_of(&entry.kid) {
            Some(origin) => format!("{} ({origin})", entry.kid),
            None => entry.kid.clone(),
        };
        if !report.signed_by.contains(&said) {
            report.signed_by.push(said);
        }
    }
    if report.witnessed == 0 {
        report.unwitnessed.clear();
    } else if report.unwitnessed.len() > MAX_UNWITNESSED {
        let more = report.unwitnessed.len() - MAX_UNWITNESSED;
        report.unwitnessed.truncate(MAX_UNWITNESSED);
        report.unwitnessed.push(format!("and {more} more"));
    }

    // A signature by a key revoked since stands where a later one by a key that is not revoked
    // chains over it.
    for (index, entry) in verified.iter().enumerate() {
        if !entry.revoked {
            continue;
        }
        if verified[index + 1..].iter().any(|later| !later.revoked) {
            report.warning(format!(
                "checkpoint {} is signed by `{}`, revoked since; a later checkpoint by a key \
                 that is not revoked chains over it",
                entry.file, entry.kid
            ));
        } else {
            report.problem(format!(
                "checkpoint {} is signed by `{}`, revoked since, and no checkpoint by a key \
                 that is not revoked chains over it",
                entry.file, entry.kid
            ));
        }
    }

    // The anchor names the seal of the last day retention deleted.
    let anchor = trail::anchor(dir).map_err(storage)?;
    if let Some(anchor) = &anchor {
        if anchor.trail != name {
            report.problem(format!("the anchor names the trail `{}`", anchor.trail));
        }
        match verified
            .iter()
            .find(|entry| entry.digest == anchor.checkpoint)
        {
            None => report.problem("the anchor names a checkpoint the trail does not hold"),
            Some(entry) => {
                if parse_name(&entry.file).is_none_or(|(_, seq)| seq.is_some())
                    || entry.checkpoint.period != anchor.through
                {
                    report.problem(format!(
                        "the anchor names {}, which is not the seal of {}",
                        entry.file, anchor.through
                    ));
                }
                if entry.checkpoint.last_seq + 1 != anchor.low_watermark {
                    report.problem(format!(
                        "the anchor keeps records from {}, and its seal ends at {}",
                        anchor.low_watermark, entry.checkpoint.last_seq
                    ));
                }
            }
        }
    }
    report.anchor = anchor.clone();

    // The records: one chain, starting where the anchor or the chain's genesis says.
    let wanted: BTreeSet<u64> = verified
        .iter()
        .map(|entry| entry.checkpoint.last_seq)
        .collect();
    let mut heads: BTreeMap<u64, Digest> = BTreeMap::new();
    let mut ranges: BTreeMap<String, (u64, u64)> = BTreeMap::new();
    let mut expected: Option<(u64, Digest)> = None;
    let mut foreign = false;
    let mut named_audit_plane = false;
    for day in trail::days(dir).map_err(storage)? {
        let records = trail::read_day(dir, &day).map_err(storage)?;
        for record in records {
            bound(&record, &verified, &mut named_audit_plane, report);
            if record.trail != name && !foreign {
                foreign = true;
                report.problem(format!(
                    "record {} names the trail `{}`",
                    record.seq, record.trail
                ));
            }
            match &expected {
                None if record.seq == 0 => {
                    if record.previous != genesis() {
                        report.problem("the first record does not start the chain");
                    }
                }
                None => {
                    match &anchor {
                        None => report.problem(format!(
                            "records 0..{} are missing and no anchor states their deletion",
                            record.seq
                        )),
                        Some(anchor) if anchor.low_watermark < record.seq => {
                            report.problem(format!(
                                "records {}..{} are missing below the first record kept",
                                anchor.low_watermark, record.seq
                            ));
                        }
                        Some(_) => {}
                    }
                    match verified
                        .iter()
                        .rev()
                        .find(|entry| entry.checkpoint.last_seq + 1 == record.seq)
                    {
                        Some(entry) if entry.checkpoint.head_digest == record.previous => {}
                        Some(entry) => report.problem(format!(
                            "the first record kept, {}, does not chain to {}",
                            record.seq, entry.file
                        )),
                        None => report.problem(format!(
                            "no checkpoint seals the record before the first one kept, {}",
                            record.seq
                        )),
                    }
                }
                Some((seq, previous)) => {
                    if record.seq != *seq {
                        report.problem(format!(
                            "record {} follows record {}",
                            record.seq,
                            seq.saturating_sub(1)
                        ));
                    }
                    if record.previous != *previous {
                        report.problem(format!(
                            "record {} does not chain to the record before it",
                            record.seq
                        ));
                    }
                }
            }
            let digest = record.digest().map_err(|error| error.to_string())?;
            if wanted.contains(&record.seq) {
                heads.insert(record.seq, digest.clone());
            }
            ranges
                .entry(trail::period_of(&day))
                .and_modify(|range| range.1 = record.seq)
                .or_insert((record.seq, record.seq));
            report.first_seq.get_or_insert(record.seq);
            report.last_seq = Some(record.seq);
            report.records += 1;
            expected = Some((record.seq + 1, digest));
        }
    }

    // Each checkpoint against the records it covers; a silent one covers none, its head checked
    // against the checkpoint before it.
    for entry in verified
        .iter()
        .filter(|entry| silent_at(&entry.file).is_none())
    {
        let (file, checkpoint) = (&entry.file, &entry.checkpoint);
        let seal = parse_name(file).is_some_and(|(_, seq)| seq.is_none());
        match ranges.get(&checkpoint.period) {
            None if anchor
                .as_ref()
                .is_some_and(|anchor| checkpoint.period <= anchor.through) => {}
            None => report.problem(format!(
                "checkpoint {file} covers records of {}, whose day file is gone",
                checkpoint.period
            )),
            Some((first, last)) => {
                if checkpoint.first_seq != *first {
                    report.problem(format!(
                        "checkpoint {file} starts at record {}, the day at {first}",
                        checkpoint.first_seq
                    ));
                }
                if checkpoint.last_seq > *last {
                    report.problem(format!(
                        "checkpoint {file} covers records up to {}, and the day ends at {last}",
                        checkpoint.last_seq
                    ));
                } else if heads.get(&checkpoint.last_seq) != Some(&checkpoint.head_digest) {
                    report.problem(format!(
                        "record {} is not the one checkpoint {file} sealed",
                        checkpoint.last_seq
                    ));
                }
                if seal && checkpoint.last_seq < *last {
                    report.problem(format!(
                        "the day {} holds records after its seal",
                        checkpoint.period
                    ));
                }
            }
        }
    }

    // Coverage: every day before the last one ended, and the Host sealed it before it wrote the
    // next one. The last day is open only while it is today (or later, by a clock ahead of this
    // one); once it ended, its seal or a checkpoint up to its last record, the one a stopping
    // Host takes, covers it (BUG-0082).
    let sealed_days: BTreeSet<&str> = verified
        .iter()
        .filter(|entry| parse_name(&entry.file).is_some_and(|(_, seq)| seq.is_none()))
        .map(|entry| entry.checkpoint.period.as_str())
        .collect();
    let last_day = ranges.keys().next_back().cloned();
    for period in ranges.keys() {
        if sealed_days.contains(period.as_str()) {
            continue;
        }
        if Some(period) == last_day.as_ref() {
            let covered = period.as_str() >= today
                || verified.iter().any(|entry| {
                    entry.checkpoint.period == *period
                        && report.last_seq == Some(entry.checkpoint.last_seq)
                });
            if covered {
                report.unsealed.push(period.clone());
            } else {
                report.problem(format!(
                    "the day {period} ended and nothing seals it: its seal or the checkpoint up \
                     to its last record is gone, or the Host stopped without taking one"
                ));
            }
        } else {
            report.problem(format!(
                "the day {period} ended and is not sealed: its seal is gone or was never written"
            ));
        }
    }
    Ok(())
}

/// Verifies the trail in `dir` from a checkpoint envelope `held` kept outside the volume. The
/// trail's checkpoints still hold it, every checkpoint before it chains back from it to the
/// first and every checkpoint after it chains on to the newest; the records kept form one chain,
/// starting at the genesis or at an anchored seal, and each record a checkpoint of that chain
/// sealed is the one it sealed. Answers the newest sequence verified. A rewritten history, a
/// prefix below the held head included, is found without trusting anything the volume holds
/// now, its keys included.
pub fn verify_from(dir: &Dir, held: &[u8]) -> Result<u64, String> {
    let storage = |error: StorageError| error.to_string();
    let start = read_unverified(held).map_err(|error| error.to_string())?;
    let held_digest = envelope_digest(held);
    let checkpoints = dir.subdir(CHECKPOINTS, false).map_err(storage)?;
    let mut chain = Vec::new();
    for name in ordered(checkpoints.names().map_err(storage)?) {
        let envelope = checkpoints
            .read(&name)
            .map_err(storage)?
            .unwrap_or_default();
        let checkpoint = read_unverified(&envelope)
            .map_err(|error| format!("checkpoint {name} does not read: {error}"))?;
        chain.push((checkpoint, envelope_digest(&envelope)));
    }
    let position = chain
        .iter()
        .position(|(_, digest)| *digest == held_digest)
        .ok_or_else(|| {
            "the trail no longer holds the checkpoint held: its history was rewritten".to_owned()
        })?;
    let mut previous = no_checkpoint();
    for (index, (checkpoint, digest)) in chain.iter().enumerate() {
        if checkpoint.previous_checkpoint != previous {
            return Err(if index <= position {
                format!(
                    "the checkpoint of {} before the one held was rewritten",
                    checkpoint.period
                )
            } else {
                format!(
                    "the checkpoint of {} does not chain to the one before it",
                    checkpoint.period
                )
            });
        }
        previous = digest.clone();
    }
    let mut heads: BTreeMap<u64, Digest> = BTreeMap::new();
    for (checkpoint, _) in &chain {
        if let Some(head) = heads.insert(checkpoint.last_seq, checkpoint.head_digest.clone())
            && head != checkpoint.head_digest
        {
            return Err(format!(
                "two checkpoints seal different records as record {}",
                checkpoint.last_seq
            ));
        }
    }
    let newest = chain
        .last()
        .map_or_else(|| start.clone(), |(checkpoint, _)| checkpoint.clone());
    let anchor = trail::anchor(dir).map_err(storage)?;
    let mut expected: Option<(u64, Digest)> = None;
    let mut first_kept = None;
    let mut seen_start = false;
    let mut last = None;
    for day in trail::days(dir).map_err(storage)? {
        for record in trail::read_day(dir, &day).map_err(storage)? {
            match &expected {
                None if record.seq == 0 => {
                    if record.previous != genesis() {
                        return Err("the first record does not start the chain".to_owned());
                    }
                }
                None => {
                    // Records below went with retention: the first one kept chains to the seal
                    // the anchor names, through the checkpoints the held one authenticates.
                    let anchored = anchor
                        .as_ref()
                        .is_some_and(|anchor| record.seq <= anchor.low_watermark);
                    let chained = heads
                        .get(&(record.seq - 1))
                        .is_some_and(|head| *head == record.previous);
                    if !anchored || !chained {
                        return Err(format!(
                            "records below {} are missing and no anchored seal accounts for them",
                            record.seq
                        ));
                    }
                }
                Some((seq, previous)) => {
                    if record.seq != *seq || record.previous != *previous {
                        return Err(format!(
                            "record {} does not follow the record before it: the history was \
                             rewritten",
                            record.seq
                        ));
                    }
                }
            }
            let digest = record.digest().map_err(|error| error.to_string())?;
            if let Some(head) = heads.get(&record.seq)
                && *head != digest
            {
                return Err(format!(
                    "record {} is not the one its checkpoint sealed: the history was rewritten",
                    record.seq
                ));
            }
            first_kept.get_or_insert(record.seq);
            seen_start |= record.seq == start.last_seq;
            expected = Some((record.seq + 1, digest));
            last = Some(record.seq);
        }
    }
    let last = last.ok_or_else(|| "the trail holds no record".to_owned())?;
    if !seen_start && first_kept.is_none_or(|first| start.last_seq >= first) {
        return Err(format!(
            "record {} the checkpoint held sealed is missing",
            start.last_seq
        ));
    }
    if last < newest.last_seq {
        return Err(format!(
            "the records end at {last}, and the newest checkpoint covers up to {}",
            newest.last_seq
        ));
    }
    Ok(last)
}
