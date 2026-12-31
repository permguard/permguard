// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The event-type index: where a ledger's events of each type are, by position in the runs the
//! Host's consumer received, never a copy of them (`req1-iam-community.md`, Tenants on the
//! volume).
//!
//! ```text
//! spaces/<plane_id>/data/tenants/<tenant>/zones/<zone>/events/<ledger>/<producer>-<run>.idx
//! ```
//!
//! One file a run, one line a record of it, in sequence order: `[seq,"event_type"]`. Listing one
//! type reads these positions and then the records at them, so no record of another type is
//! decoded. The runs stay the only copy of the bytes and the authority: the index is built from
//! them as a read needs it, from the position after its last line through what the run
//! acknowledged, and a line a crash tore is cut and written again. A run the consumer no longer
//! holds takes its file with it, and deleting the tenant removes `tenants/<tenant>/` whole.
//!
//! Kept on a volume. A Control Plane on `postgresql-s3` keeps none and reads its runs in order.

use std::collections::HashMap;
use std::io::{Seek as _, SeekFrom, Write as _};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use permguard_core::authz::Resource;
use permguard_core::encoding::hex;
use permguard_core::identifier::{LedgerId, ZoneId};
use permguard_host::composition::{ConsumedRun, StreamConsumer};
use permguard_host_core::storage::Dir;
use serde_json::Value;

/// The directory a zone keeps its event indexes in, below the zone's.
pub const DIRECTORY: &str = "events";

/// What a run's index file is named with.
const SUFFIX: &str = ".idx";

/// How many records one catch-up reads of a run at a time.
const PAGE: usize = 256;

/// The event-type indexes below a Control Plane's data in its space.
pub struct EventIndex {
    /// `spaces/<plane_id>/data/`.
    data: PathBuf,
    /// One gate per ledger: a catch-up reads its run's file, then appends to it.
    gates: Mutex<HashMap<PathBuf, Arc<Mutex<()>>>>,
}

impl std::fmt::Debug for EventIndex {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("EventIndex")
            .field("data", &self.data)
            .finish_non_exhaustive()
    }
}

/// One run's positions, as far as its index reaches.
struct Indexed {
    /// `(seq, event_type)`, in sequence order.
    lines: Vec<(u64, String)>,
    /// How many bytes of the file those lines are.
    length: u64,
}

impl Indexed {
    fn through(&self) -> u64 {
        self.lines.last().map_or(0, |(seq, _)| *seq)
    }
}

impl EventIndex {
    /// The indexes below `data`, a Control Plane's data in its space.
    pub fn new(data: impl Into<PathBuf>) -> Self {
        Self {
            data: data.into(),
            gates: Mutex::new(HashMap::new()),
        }
    }

    /// The directory of the ledger `resource` names: its zone's, in its tenant's.
    fn directory(&self, resource: &Resource) -> Result<PathBuf, String> {
        let Resource::Ledger {
            tenant,
            zone_id,
            ledger_id,
            ..
        } = resource
        else {
            return Err(format!("`{resource}` names no ledger"));
        };
        let zone = ZoneId::parse(zone_id)
            .ok_or_else(|| format!("`{zone_id}` is not a name an index is kept under"))?;
        let ledger = LedgerId::parse(ledger_id)
            .ok_or_else(|| format!("`{ledger_id}` is not a name an index is kept under"))?;
        Ok(
            permguard_host::spaces::tenants::zone_directory(&self.data, *tenant, zone)
                .join(DIRECTORY)
                .join(ledger.to_string()),
        )
    }

    fn gate(&self, directory: &Path) -> Arc<Mutex<()>> {
        let mut gates = self
            .gates
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Arc::clone(gates.entry(directory.to_path_buf()).or_default())
    }

    /// The positions of `types` in `run` over `resource`, from `from` through `last`, in order,
    /// once the run's index holds every record it acknowledged: `None` when the examination bound
    /// stopped the index before that. Each record indexed counts as one examined.
    pub fn positions(
        &self,
        host: &StreamConsumer,
        resource: &Resource,
        run: &ConsumedRun,
        types: &[String],
        (from, last): (u64, u64),
        examined: &mut usize,
    ) -> Result<Option<Vec<u64>>, String> {
        let directory = self.directory(resource)?;
        let gate = self.gate(&directory);
        let _held = gate
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let dir = Dir::create_root(&directory).map_err(|error| error.to_string())?;
        let name = file_name(run);
        let mut indexed = read(&dir, &name)?;
        if !caught_up(host, resource, run, &dir, &name, &mut indexed, examined)? {
            return Ok(None);
        }
        Ok(Some(
            indexed
                .lines
                .into_iter()
                .filter(|(seq, event_type)| {
                    (from..=last).contains(seq) && types.iter().any(|asked| asked == event_type)
                })
                .map(|(seq, _)| seq)
                .collect(),
        ))
    }

    /// Removes the index of every run of the ledger `resource` names but `runs`: a run the
    /// consumer no longer holds leaves no positions behind.
    pub fn retain(&self, resource: &Resource, runs: &[ConsumedRun]) -> Result<(), String> {
        let directory = self.directory(resource)?;
        if !directory.is_dir() {
            return Ok(());
        }
        let gate = self.gate(&directory);
        let _held = gate
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let dir = Dir::open(&directory).map_err(|error| error.to_string())?;
        let kept: Vec<String> = runs.iter().map(file_name).collect();
        for name in dir.names().map_err(|error| error.to_string())? {
            if name.ends_with(SUFFIX) && !kept.contains(&name) {
                dir.unlink(&name).map_err(|error| error.to_string())?;
            }
        }
        Ok(())
    }
}

/// The file `run`'s positions are kept in.
fn file_name(run: &ConsumedRun) -> String {
    format!("{}-{}{SUFFIX}", run.producer.hex(), hex(&run.run))
}

/// The lines of `name` up to the first that does not read, which a crash tore: what follows it is
/// indexed again.
fn read(dir: &Dir, name: &str) -> Result<Indexed, String> {
    let bytes = dir
        .read(name)
        .map_err(|error| error.to_string())?
        .unwrap_or_default();
    let mut indexed = Indexed {
        lines: Vec::new(),
        length: 0,
    };
    for line in bytes.split_inclusive(|byte| *byte == b'\n') {
        let Some(body) = line.strip_suffix(b"\n") else {
            break;
        };
        let Ok((seq, event_type)) = serde_json::from_slice::<(u64, String)>(body) else {
            break;
        };
        if seq <= indexed.through() {
            break;
        }
        indexed.lines.push((seq, event_type));
        indexed.length += line.len() as u64;
    }
    Ok(indexed)
}

/// Indexes what `run` acknowledged past `indexed`, appending to `name`: `false` when the
/// examination bound stopped it first, what it indexed kept.
fn caught_up(
    host: &StreamConsumer,
    resource: &Resource,
    run: &ConsumedRun,
    dir: &Dir,
    name: &str,
    indexed: &mut Indexed,
    examined: &mut usize,
) -> Result<bool, String> {
    let mut next = (indexed.through() + 1).max(run.oldest_retained);
    if next > run.acked {
        return Ok(true);
    }
    let opened = if dir.exists(name).map_err(|error| error.to_string())? {
        dir.open_write(name)
    } else {
        dir.create_exclusive(name)
    };
    let mut file = opened.map_err(|error| error.to_string())?;
    // What a crash tore past the lines that read goes.
    let length = file.metadata().map_err(|error| error.to_string())?.len();
    if length != indexed.length {
        permguard_host_core::storage::write::truncate(dir, name, &file, indexed.length)
            .map_err(|error| error.to_string())?;
    }
    file.seek(SeekFrom::End(0))
        .map_err(|error| error.to_string())?;
    let mut complete = true;
    'run: while next <= run.acked {
        let page = host.records(resource, &run.producer, &run.run, next, PAGE)?;
        if page.records.is_empty() {
            break;
        }
        let mut lines = Vec::new();
        for (seq, bytes) in page.records {
            if seq > run.acked {
                break;
            }
            if *examined >= permguard_stream::window::MAX_EXAMINED {
                complete = false;
                append(&mut file, &lines)?;
                break 'run;
            }
            *examined += 1;
            let record: Value = serde_json::from_slice(&bytes)
                .map_err(|error| format!("a record of the Host's stream: {error}"))?;
            let event_type = record
                .get("event_type")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            let mut line = serde_json::to_vec(&(seq, &event_type))
                .map_err(|error| format!("an index line: {error}"))?;
            line.push(b'\n');
            lines.push(line);
            indexed.lines.push((seq, event_type));
            next = seq + 1;
        }
        append(&mut file, &lines)?;
    }
    Ok(complete)
}

fn append(file: &mut std::fs::File, lines: &[Vec<u8>]) -> Result<(), String> {
    file.write_all(&lines.concat())
        .map_err(|error| format!("appending to an event index: {error}"))
}
