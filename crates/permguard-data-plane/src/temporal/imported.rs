// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The origins' history the member Host imported (WP-6.2c2b1, owner decisions of 2026-10-19).
//!
//! ```text
//! the Host's consumer of data/events      the origins' runs, verbatim, and the import's state
//!   ─▶ planes/data/temporal/<zone>/<ledger>/imported/<origin>/<run>/indexes
//!        the positions by type, history, action, kind and time: rebuildable, caught up from
//!        the consumer before a shared decision reads its window
//! ```
//!
//! The plane keeps no imported record: every read goes to the consumer. It keeps where each record
//! is, per origin and run, as it does for its own stream since WP-6.2a, so a decision reads its
//! window and never the whole imported history. What freshness and completeness are measured from
//! is the Host's: the checkpoint it last verified, when, and the gaps it keeps.
//!
//! The floor registered on the consumer is the last sequence of each imported run no loaded window
//! reads any more; a run not measured is kept whole.

use permguard_core::encoding::hex;
use permguard_core::identifier::{HostId, LedgerId, ZoneId};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};

use permguard_core::authz::Resource;
use permguard_events::index::{Index, JournalError, Located, Query};
use permguard_host::composition::{StreamConsumer, StreamFloor};
use permguard_host::membership::import::{Checkpoint, State};
use serde_json::Value;

/// The most records one read of the consumer takes.
const READ_PAGE: usize = 1024;

/// The widest gap between two wanted sequences a scan reads across rather than skipping.
const SCAN_GAP: u64 = 64;

/// Below a ledger's plane-side directory, where the imported runs are indexed.
const IMPORTED_DIR: &str = "imported";

fn io(error: impl std::fmt::Display) -> JournalError {
    JournalError::Io(error.to_string())
}

/// The floor this plane registers on the consumer of `data/events`: per resource and run, the
/// last sequence no loaded window reads any more, as the plane last measured it.
#[derive(Debug, Default)]
pub struct ImportFloors(Mutex<BTreeMap<(String, [u8; 16]), u64>>);

impl StreamFloor for ImportFloors {
    fn retention_safe(&self, resource: &str, run: &[u8; 16]) -> Option<u64> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&(resource.to_owned(), *run))
            .copied()
    }
}

/// One imported run's index, and what it covers, kept so a decision does not walk it.
struct Run {
    index: Index,
    /// The last sequence indexed.
    covered: u64,
    /// The first sequence the index still names: what the consumer pruned below is forgotten.
    forgotten_below: u64,
}

/// This plane's own journal, as the logical index reads it (WP-6.4b).
pub trait Local: Send + Sync {
    /// This plane's own record of `(source, event_id)`, when its journal holds one recorded under
    /// exactly that source.
    fn copy(
        &self,
        zone: ZoneId,
        ledger: LedgerId,
        source: &str,
        event_id: &str,
    ) -> Result<Option<Value>, JournalError>;

    /// This plane's own records after local position `after`, at most `limit`, with their local
    /// positions, in local order.
    fn after(
        &self,
        zone: ZoneId,
        ledger: LedgerId,
        after: u64,
        limit: usize,
    ) -> Result<Vec<(u64, Value)>, JournalError>;
}

/// One ledger's imported runs, by `(origin, run)`.
struct Ledger {
    zone: ZoneId,
    ledger: LedgerId,
    resource: Resource,
    directory: PathBuf,
    runs: BTreeMap<(HostId, [u8; 16]), Run>,
    /// The durable logical index across origins (WP-6.4b). One that did not read starts empty,
    /// every run behind it and its local mark at zero: rebuilt from the consumer and this plane's
    /// journal, the authorities.
    logical: super::logical::Logical,
}

/// One ledger's imported runs, shared by the reads and the floor's measure.
type OpenLedger = Arc<Mutex<Ledger>>;

/// What a shared decision knows of a ledger's imported history.
#[derive(Debug, Clone, Default)]
pub struct Shared {
    /// The Host's import state: the checkpoint it last verified, when, and its gaps.
    pub state: Option<State>,
    /// That checkpoint's claims, read again from what the Host kept.
    pub checkpoint: Option<Checkpoint>,
    /// Each run the checkpoint names past what the consumer holds:
    /// `(origin, run, held, checkpointed)`.
    pub behind: Vec<(HostId, [u8; 16], u64, u64)>,
    /// What the plane has indexed of every imported run: a rebuild's invalidation mark.
    pub watermark: String,
    /// Every imported run the consumer holds, other than this Host's own, with the gaps the Host
    /// recorded for it: the exact vector frontier a decision cites (WP-6.4a), sorted.
    pub frontier: Vec<permguard_core::frontier::FrontierRun>,
    /// The required origins: those the verified checkpoint names, other than this Host, in hex,
    /// sorted.
    pub required: Vec<String>,
}

/// The imported history this plane reads.
pub struct Imported {
    consumer: StreamConsumer,
    host_id: HostId,
    /// `planes/data/temporal`.
    root: PathBuf,
    floors: Arc<ImportFloors>,
    ledgers: Mutex<BTreeMap<(ZoneId, LedgerId), OpenLedger>>,
    /// This plane's own journal, for the local half of the logical index.
    local: Option<Arc<dyn Local>>,
    /// The origins already said to be left out of shared decisions, per resource (BUG-0137).
    left_out: Mutex<std::collections::BTreeSet<(String, HostId)>>,
}

impl Imported {
    /// The imported history of `consumer`, this Host's own runs excluded, indexed under `root`;
    /// the floor is registered on the consumer, so a consumer that keeps none refuses.
    pub fn new(
        consumer: StreamConsumer,
        host_id: HostId,
        root: PathBuf,
    ) -> Result<Self, JournalError> {
        let floors = Arc::new(ImportFloors::default());
        consumer
            .retain_above(Arc::clone(&floors) as Arc<dyn StreamFloor>)
            .map_err(|error| {
                JournalError::Io(format!(
                    "the Host's event consumer keeps no floor, so it would delete imported history \
                     a loaded window still reads: {error}"
                ))
            })?;
        Ok(Self {
            consumer,
            host_id,
            root,
            floors,
            ledgers: Mutex::new(BTreeMap::new()),
            local: None,
            left_out: Mutex::new(std::collections::BTreeSet::new()),
        })
    }

    /// Reads this plane's own journal as well, for the local half of the logical index (WP-6.4b).
    pub fn with_local(mut self, local: Arc<dyn Local>) -> Self {
        self.local = Some(local);
        self
    }

    /// This Host's id, in hex: the origin its own records carry.
    pub fn own(&self) -> String {
        self.host_id.hex()
    }

    fn ledger(&self, zone: ZoneId, ledger: LedgerId) -> Arc<Mutex<Ledger>> {
        let mut held = self.ledgers.lock().unwrap_or_else(PoisonError::into_inner);
        Arc::clone(held.entry((zone, ledger)).or_insert_with(|| {
            let (logical, _) =
                super::logical::Logical::open(&super::host::directory(&self.root, zone, ledger));
            Arc::new(Mutex::new(Ledger {
                zone,
                ledger,
                // As the runs it imports are keyed: `platform`'s until the streams
                // are filed by the zone's tenant (WP-40).
                resource: crate::authz::gate::ledger_resource(
                    permguard_core::identifier::Tenant::Platform,
                    zone,
                    ledger,
                ),
                directory: super::host::directory(&self.root, zone, ledger).join(IMPORTED_DIR),
                runs: BTreeMap::new(),
                logical,
            }))
        }))
    }

    /// Indexes what the consumer holds of every imported run of the ledger past what is indexed,
    /// and forgets what it no longer holds.
    fn catch_up(&self, ledger: &mut Ledger) -> Result<(), JournalError> {
        let held: Vec<_> = self
            .consumer
            .runs(&ledger.resource)
            .map_err(io)?
            .into_iter()
            .filter(|run| run.producer != self.host_id)
            .collect();
        // A run the consumer no longer holds names nothing readable (after the review).
        ledger.runs.retain(|(origin, run), _| {
            held.iter()
                .any(|kept| kept.producer == *origin && kept.run == *run)
        });
        for run in held {
            let key = (run.producer, run.run);
            // An index ahead of what the consumer holds, a consumer restored to an older state,
            // describes records that are not there: rebuilt from the consumer, the authority.
            if ledger
                .runs
                .get(&key)
                .is_some_and(|indexed| indexed.covered > run.acked)
                && let Some(mut stale) = ledger.runs.remove(&key)
            {
                stale.index.reset()?;
            }
            if !ledger.runs.contains_key(&key) {
                let directory = ledger
                    .directory
                    .join(run.producer.hex())
                    .join(hex(&run.run));
                std::fs::create_dir_all(&directory).map_err(io)?;
                // A missing or damaged index is rebuilt from the consumer, the authority.
                let (mut index, loaded) = Index::detached(&directory)?;
                if !loaded {
                    index.reset()?;
                }
                let mut covered = index.covered_through();
                // An index ahead of the consumer, or one ahead of what the logical index saved of
                // the run — a crash between their writes, a logical index lost: read the run
                // again from the consumer.
                if covered > run.acked
                    || ledger
                        .logical
                        .run_through(&run.producer.hex(), &hex(&run.run))
                        < covered
                {
                    index.reset()?;
                    covered = 0;
                }
                ledger.runs.insert(
                    key,
                    Run {
                        index,
                        covered,
                        forgotten_below: 1,
                    },
                );
            }
            let Some(indexed) = ledger.runs.get_mut(&key) else {
                continue;
            };
            if run.oldest_retained > indexed.forgotten_below {
                indexed.index.forget_below(run.oldest_retained)?;
                indexed.forgotten_below = run.oldest_retained;
            }
            let mut next = indexed.covered.max(run.oldest_retained.saturating_sub(1)) + 1;
            let mut staged = false;
            while next <= run.acked {
                let page = self
                    .consumer
                    .records(&ledger.resource, &run.producer, &run.run, next, READ_PAGE)
                    .map_err(io)?;
                if page.records.is_empty() {
                    break;
                }
                for (seq, bytes) in &page.records {
                    let value: Value = serde_json::from_slice(bytes).map_err(|error| {
                        JournalError::Corrupt(format!("an imported event record: {error}"))
                    })?;
                    let Some((mut entry, _)) = permguard_events::index::entry_of(&value, 0, 0, 0)
                    else {
                        return Err(JournalError::Corrupt(
                            "an imported event record the index cannot place".to_owned(),
                        ));
                    };
                    // The run's own sequence: one index per run.
                    entry.seq = *seq;
                    // Every imported position, in the logical index across origins (WP-6.4b),
                    // and this plane's own copy of a key the index did not hold yet.
                    let logical_key = super::logical::key_of(&value);
                    let new = !ledger.logical.holds(&logical_key);
                    ledger.logical.observe(&value);
                    if new
                        && super::logical::Logical::vouched(&logical_key)
                        && let Some(own) =
                            self.own_copy(ledger.zone, ledger.ledger, &logical_key)?
                    {
                        ledger.logical.observe(&own);
                    }
                    indexed.index.stage(
                        entry,
                        Located {
                            seq: *seq,
                            segment: 0,
                            offset: 0,
                            length: 0,
                        },
                    )?;
                    staged = true;
                    next = seq + 1;
                }
            }
            if staged {
                indexed.index.sync()?;
                indexed.covered = next - 1;
                ledger.logical.read_run_through(
                    &run.producer.hex(),
                    &hex(&run.run),
                    indexed.covered,
                );
            }
        }
        // A run gone from the consumer is no mark to keep.
        let runs: std::collections::BTreeSet<(String, String)> = ledger
            .runs
            .keys()
            .map(|(origin, run)| (origin.hex(), hex(run)))
            .collect();
        ledger.logical.keep_runs(&runs);
        self.catch_up_local(ledger)?;
        ledger.logical.save()
    }

    /// This plane's own copy of a vouched-for key, when its journal holds one.
    fn own_copy(
        &self,
        zone: ZoneId,
        ledger: LedgerId,
        key: &super::logical::Key,
    ) -> Result<Option<Value>, JournalError> {
        let (Some(local), Some(source)) = (&self.local, key.0.strip_prefix("source:")) else {
            return Ok(None);
        };
        local.copy(zone, ledger, source, &key.1)
    }

    /// The local half of the logical index: this plane's own records past the local mark, each
    /// indexed when another origin already holds its key. The rest need no entry: an imported copy
    /// arriving later finds them by `own_copy`.
    fn catch_up_local(&self, ledger: &mut Ledger) -> Result<(), JournalError> {
        let Some(local) = &self.local else {
            return Ok(());
        };
        // A logical index rebuilt starts with its mark at zero: this plane's journal is read again
        // from its start.
        loop {
            let page = local.after(
                ledger.zone,
                ledger.ledger,
                ledger.logical.local_through(),
                READ_PAGE,
            )?;
            let Some((last, _)) = page.last() else {
                return Ok(());
            };
            let last = *last;
            for (_, record) in &page {
                if ledger.logical.holds(&super::logical::key_of(record)) {
                    ledger.logical.observe(record);
                }
            }
            ledger.logical.read_local_through(last);
            if page.len() < READ_PAGE {
                return Ok(());
            }
        }
    }

    /// The keys the ledger's logical index holds as conflicted, caught up first.
    pub fn conflicting(
        &self,
        zone: ZoneId,
        ledger: LedgerId,
    ) -> Result<std::collections::BTreeSet<super::logical::Key>, JournalError> {
        let held = self.ledger(zone, ledger);
        let mut held = held.lock().unwrap_or_else(PoisonError::into_inner);
        self.catch_up(&mut held)?;
        Ok(held.logical.conflicting())
    }

    /// Every quarantined occurrence of `history` with its event time in `[from, until]`, as the
    /// logical index holds it once caught up.
    pub fn quarantined(
        &self,
        zone: ZoneId,
        ledger: LedgerId,
        history: &str,
        from: i64,
        until: i64,
    ) -> Result<Vec<super::logical::Entry>, JournalError> {
        let held = self.ledger(zone, ledger);
        let mut held = held.lock().unwrap_or_else(PoisonError::into_inner);
        self.catch_up(&mut held)?;
        Ok(held
            .logical
            .quarantined(history, from, until)
            .into_iter()
            .cloned()
            .collect())
    }

    /// The imported records a temporal question needs, every imported run's index scanned.
    ///
    /// With `bound`, no further than the frontier a decision captured (WP-6.4a, after the review):
    /// a run it does not name is not read, and a run it names is read through its
    /// `covered_through`, so the replay ranges over exactly what the decision cites.
    pub fn window(
        &self,
        zone: ZoneId,
        ledger: LedgerId,
        query: &Query,
        bound: Option<&[permguard_core::frontier::FrontierRun]>,
    ) -> Result<Vec<Value>, JournalError> {
        let held = self.ledger(zone, ledger);
        let mut held = held.lock().unwrap_or_else(PoisonError::into_inner);
        self.catch_up(&mut held)?;
        // Unbound, the origins the verified checkpoint names, as a bound frontier names them
        // (BUG-0137): an origin the coordinator stopped vouching for is not read.
        let vouched = match bound {
            None => self.vouched(&held.resource)?,
            Some(_) => None,
        };
        let mut found = Vec::new();
        for ((origin, run), indexed) in &held.runs {
            if vouched
                .as_ref()
                .is_some_and(|vouched| !vouched.contains(origin))
            {
                continue;
            }
            let through = match bound {
                None => u64::MAX,
                Some(bound) => match bound
                    .iter()
                    .find(|named| named.origin == origin.hex() && named.run == hex(run))
                {
                    Some(named) => named.covered_through,
                    None => continue,
                },
            };
            let mut seqs: Vec<u64> = indexed
                .index
                .scan(query)
                .into_iter()
                .map(|located| located.seq)
                .filter(|seq| *seq <= through)
                .collect();
            seqs.sort_unstable();
            let mut at = 0;
            while at < seqs.len() {
                // Sequences close enough together are read in one page; what lies between two far
                // apart is not read.
                let first = seqs[at];
                let mut last = first;
                for next in &seqs[at + 1..] {
                    if next - last > SCAN_GAP || next - first >= READ_PAGE as u64 {
                        break;
                    }
                    last = *next;
                }
                let limit = usize::try_from(last - first + 1).unwrap_or(READ_PAGE);
                let page = self
                    .consumer
                    .records(&held.resource, origin, run, first, limit)
                    .map_err(io)?;
                // A record the index names and the consumer does not answer is history this
                // decision would run without: refused rather than read short (after the review).
                let returned: Vec<u64> = page.records.iter().map(|(seq, _)| *seq).collect();
                if let Some(missing) = seqs[at..]
                    .iter()
                    .take_while(|seq| **seq <= last)
                    .find(|seq| returned.binary_search(seq).is_err())
                {
                    return Err(JournalError::Corrupt(format!(
                        "the imported run {} of {} does not hold sequence {missing}, which its \
                         index names",
                        hex(run),
                        origin.hex()
                    )));
                }
                let read_through = last;
                for (seq, bytes) in page.records {
                    if seqs.binary_search(&seq).is_ok() {
                        found.push(serde_json::from_slice(&bytes).map_err(|error| {
                            JournalError::Corrupt(format!("an imported event record: {error}"))
                        })?);
                    }
                }
                while at < seqs.len() && seqs[at] <= read_through {
                    at += 1;
                }
            }
        }
        Ok(found)
    }

    /// The origins the checkpoint the Host last verified names, when it verified one: the only
    /// origins a shared decision reads (BUG-0137). `None` before any checkpoint is verified.
    fn vouched(
        &self,
        resource: &Resource,
    ) -> Result<Option<std::collections::BTreeSet<HostId>>, JournalError> {
        let Some(state) = self.consumer.import_state(resource).map_err(io)? else {
            return Ok(None);
        };
        let checkpoint = permguard_objects::cose::Sign1::decode(&state.checkpoint)
            .ok()
            .and_then(|sign1| Checkpoint::decode(sign1.payload_unverified()).ok())
            .ok_or_else(|| {
                JournalError::Corrupt(
                    "the Host's import state holds a checkpoint that does not read".to_owned(),
                )
            })?;
        Ok(Some(
            checkpoint
                .origins
                .iter()
                .map(|origin| origin.host_id)
                .collect(),
        ))
    }

    /// Says once per resource and origin that an origin the verified checkpoint no longer names,
    /// suspended, revoked or forked, is left out of shared decisions (BUG-0137).
    fn leave_out(&self, resource: &Resource, origin: &HostId) {
        let mut said = self.left_out.lock().unwrap_or_else(PoisonError::into_inner);
        if said.insert((resource.to_string(), *origin)) {
            tracing::info!(
                event.name = "temporal.origin_left_out",
                component = "data-plane",
                resource = %resource,
                origin = %origin.hex(),
                "an origin the coordinator's verified checkpoint no longer names is left out of \
                 shared decisions"
            );
        }
    }

    /// What a shared decision knows of the ledger's imported history now.
    pub fn shared(&self, zone: ZoneId, ledger: LedgerId) -> Result<Shared, JournalError> {
        let held = self.ledger(zone, ledger);
        let mut held = held.lock().unwrap_or_else(PoisonError::into_inner);
        self.catch_up(&mut held)?;
        let state = self.consumer.import_state(&held.resource).map_err(io)?;
        // The checkpoint as the Host kept it after verifying it: read for its claims. One that
        // does not read, or names another ledger or origin set, vouches for nothing (after the
        // review): refused, never read as no run behind.
        let checkpoint = match &state {
            None => None,
            Some(state) => {
                let read = permguard_objects::cose::Sign1::decode(&state.checkpoint)
                    .ok()
                    .and_then(|sign1| Checkpoint::decode(sign1.payload_unverified()).ok())
                    .ok_or_else(|| {
                        JournalError::Corrupt(
                            "the Host's import state holds a checkpoint that does not read"
                                .to_owned(),
                        )
                    })?;
                if read.resource != held.resource.to_string() || read.revision != state.revision {
                    return Err(JournalError::Corrupt(
                        "the Host's import state holds a checkpoint of another ledger or origin \
                         set"
                        .to_owned(),
                    ));
                }
                Some(read)
            }
        };
        let runs = self.consumer.runs(&held.resource).map_err(io)?;
        // The frontier is what the plane indexed — what a decision can read — of every imported
        // run, and of every run the checkpoint names or a gap cites that it holds nothing of, at
        // zero (WP-6.4a, after the review). Sorted by origin and run.
        // `catch_up` never indexes this Host's own runs, so the index holds imported runs only.
        let mut named: BTreeMap<(HostId, [u8; 16]), (u64, u64)> = held
            .runs
            .iter()
            .map(|(key, indexed)| {
                // Caught up through what it indexed, or through the last sequence below what the
                // run still retains, which there is nothing left to read of.
                let through = indexed
                    .covered
                    .max(indexed.forgotten_below.saturating_sub(1));
                (*key, (through, indexed.forgotten_below))
            })
            .collect();
        if let Some(checkpoint) = &checkpoint {
            for origin in checkpoint
                .origins
                .iter()
                .filter(|origin| origin.host_id != self.host_id)
            {
                for run in &origin.runs {
                    named.entry((origin.host_id, run.run)).or_insert((0, 0));
                }
            }
        }
        if let Some(state) = &state {
            for gap in state.gaps.iter().filter(|gap| gap.origin != self.host_id) {
                named.entry((gap.origin, gap.run)).or_insert((0, 0));
            }
        }
        // Only the origins the verified checkpoint names: one the coordinator suspended, revoked
        // or found forking is no longer vouched for, and its runs leave the frontier a shared
        // decision reads (BUG-0137).
        if let Some(checkpoint) = &checkpoint {
            let vouched: std::collections::BTreeSet<HostId> = checkpoint
                .origins
                .iter()
                .map(|origin| origin.host_id)
                .collect();
            named.retain(|(origin, _), _| {
                let kept = vouched.contains(origin);
                if !kept {
                    self.leave_out(&held.resource, origin);
                }
                kept
            });
        }
        let frontier: Vec<permguard_core::frontier::FrontierRun> = named
            .into_iter()
            .map(|((origin, run), (covered_through, low_watermark))| {
                permguard_core::frontier::FrontierRun {
                    origin: origin.hex(),
                    run: hex(&run),
                    covered_through,
                    low_watermark,
                    gaps: state
                        .as_ref()
                        .map(|state| {
                            state
                                .gaps
                                .iter()
                                .filter(|gap| gap.origin == origin && gap.run == run)
                                .map(|gap| permguard_core::frontier::FrontierGap {
                                    from: gap.from,
                                    through: gap.through,
                                })
                                .collect()
                        })
                        .unwrap_or_default(),
                }
            })
            .collect();
        let mut required: Vec<String> = checkpoint
            .as_ref()
            .map(|checkpoint| {
                checkpoint
                    .origins
                    .iter()
                    .filter(|origin| origin.host_id != self.host_id)
                    .map(|origin| origin.host_id.hex())
                    .collect()
            })
            .unwrap_or_default();
        required.sort();
        required.dedup();
        let mut behind = Vec::new();
        if let Some(checkpoint) = &checkpoint {
            for origin in checkpoint
                .origins
                .iter()
                .filter(|origin| origin.host_id != self.host_id)
            {
                for named in &origin.runs {
                    let have = runs
                        .iter()
                        .find(|run| run.producer == origin.host_id && run.run == named.run)
                        .map_or(0, |run| run.acked);
                    if have < named.acked {
                        behind.push((origin.host_id, named.run, have, named.acked));
                    }
                }
            }
        }
        // Of the vouched origins only, as the frontier: when the coordinator stops vouching for
        // one, the watermark moves, so every engine that replayed its history is rebuilt without
        // it at once, never at the next restart (BUG-0137).
        let vouched: Option<std::collections::BTreeSet<HostId>> =
            checkpoint.as_ref().map(|checkpoint| {
                checkpoint
                    .origins
                    .iter()
                    .map(|origin| origin.host_id)
                    .collect()
            });
        let watermark = held
            .runs
            .iter()
            .filter(|((origin, _), _)| vouched.as_ref().is_none_or(|set| set.contains(origin)))
            .map(|((origin, run), indexed)| {
                format!("{}:{}:{}", origin.hex(), hex(run), indexed.covered)
            })
            .collect::<Vec<_>>()
            .join(",");
        Ok(Shared {
            state,
            checkpoint,
            behind,
            watermark,
            frontier,
            required,
        })
    }

    /// Measures, for every imported run of every ledger read so far, the last sequence observed
    /// before `horizon` (epoch seconds), counted contiguously from what the run still holds: what a
    /// loaded window no longer reads, which the consumer may delete.
    ///
    /// A ledger that cannot be measured keeps the floor last measured, the safe direction, and the
    /// others are measured: the first failure is answered once they are.
    pub fn refresh_floors(&self, horizon: i64) -> Result<(), JournalError> {
        // Every ledger the consumer holds, whether a decision read it or not (after the review):
        // one nobody reads still gets its floor from the horizon. A run held under a name that is
        // no id has no floor, and without one the consumer deletes nothing of it.
        let resources = self
            .consumer
            .resources()
            .map_err(io)?
            .warn_and_go_on("imported events");
        // One ledger that cannot be measured keeps no other from its floor; the first is answered.
        let mut first = None;
        for resource in resources {
            if let Resource::Ledger {
                plane,
                zone_id,
                ledger_id,
                ..
            } = &resource
                && plane == "data"
            {
                match ZoneId::parse(zone_id).zip(LedgerId::parse(ledger_id)) {
                    Some((zone, ledger)) => {
                        self.ledger(zone, ledger);
                    }
                    None => {
                        first.get_or_insert_with(|| {
                            io(format!("`{resource}` names no ledger by its ids"))
                        });
                    }
                }
            }
        }
        let ledgers: Vec<Arc<Mutex<Ledger>>> = self
            .ledgers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .values()
            .cloned()
            .collect();
        for held in ledgers {
            let mut held = held.lock().unwrap_or_else(PoisonError::into_inner);
            if let Err(error) = self.refresh_floor(&mut held, horizon) {
                first.get_or_insert(error);
            }
        }
        first.map_or(Ok(()), Err)
    }

    /// Measures the floor of every imported run of one ledger.
    fn refresh_floor(&self, held: &mut Ledger, horizon: i64) -> Result<(), JournalError> {
        self.catch_up(held)?;
        // What no loaded window reads is no longer a logical occurrence to keep (WP-6.4b); the
        // local mark is saved with it, so a restart reads little of this plane's journal again.
        held.logical.forget_older(horizon);
        held.logical.flush()?;
        let runs = self.consumer.runs(&held.resource).map_err(io)?;
        let resource = held.resource.to_string();
        for run in runs.iter().filter(|run| run.producer != self.host_id) {
            let Some(indexed) = held.runs.get(&(run.producer, run.run)) else {
                continue;
            };
            let mut occurred: BTreeMap<u64, i64> = BTreeMap::new();
            for (key, located) in indexed.index.entries() {
                occurred.insert(located.seq, key.occurred_at);
            }
            let mut through = run.oldest_retained.saturating_sub(1);
            for seq in run.oldest_retained.max(1)..=run.acked {
                match occurred.get(&seq) {
                    Some(at) if *at < horizon => through = seq,
                    _ => break,
                }
            }
            self.floors
                .0
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert((resource.clone(), run.run), through);
        }
        Ok(())
    }
}

/// The logical occurrences of `records`, merged from this plane's own stream and the imported
/// origins, in the deterministic order (owner decision of 2026-10-18, `5-data-plane-temporal.md`):
/// one key is a trusted source and the `event_id`. Equal digests apply once, the first in order
/// kept; different digests are a conflict, and the occurrence is quarantined from shared
/// decisions: every copy of it is left out. A record with no `source`, or the anonymous one,
/// keys by its origin instead (owner decision of 2026-10-19): an identity nobody vouched for
/// never collapses nor quarantines another origin's occurrence. Answers the records kept and how
/// many were quarantined.
pub fn deduplicated(
    mut records: Vec<Value>,
    known: &std::collections::BTreeSet<super::logical::Key>,
) -> (Vec<Value>, usize) {
    records.sort_by_key(super::order_of);
    let key_of = super::logical::key_of;
    let digest_of = |record: &Value| {
        record
            .get("occurrence_digest")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned()
    };
    let mut seen: BTreeMap<(String, String), String> = BTreeMap::new();
    // What the durable index already knows to conflict, beyond this window (WP-6.4b): a copy
    // outside the window still quarantines the one inside it.
    let mut conflicting: std::collections::BTreeSet<(String, String)> = records
        .iter()
        .map(key_of)
        .filter(|key| known.contains(key))
        .collect();
    for record in &records {
        let key = key_of(record);
        let digest = digest_of(record);
        match seen.get(&key) {
            Some(held) if *held != digest => {
                conflicting.insert(key);
            }
            Some(_) => {}
            None => {
                seen.insert(key, digest);
            }
        }
    }
    let mut kept = Vec::with_capacity(records.len());
    let mut applied: std::collections::BTreeSet<(String, String)> =
        std::collections::BTreeSet::new();
    for record in records {
        let key = key_of(&record);
        if conflicting.contains(&key) || !applied.insert(key) {
            continue;
        }
        kept.push(record);
    }
    (kept, conflicting.len())
}

#[cfg(test)]
mod tests;
