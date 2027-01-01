// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The decision log on the Host's stream producer (WP-6.1, owner decisions of 2026-10-16 and
//! 2026-10-18).
//!
//! ```text
//! decide ──► HostLog ──► data/decisions, one stream per (zone, ledger)
//!                            │  the Host's producer: run, sequence, flush, reserve
//!                            ▼  sealed under data.attest, shipped over decisions.ship
//!                        coordinator
//! ```
//!
//! The plane owns no spool, sequence or signer here. A record names its place as the Host's
//! engine gives it: `stream.id` is the `host_id`, `stream.instance` the run, `seq` and `prev` the
//! engine's own, built under the lock that hands sequences out so no two records claim one.
//!
//! **`required` is the only mode written.** A decision is answered only once its record, and the
//! marker that governs it, are durable; one that cannot be recorded is refused `unavailable`,
//! whether the stream holds more than its bounds allow unacknowledged or the engine refuses the
//! append.
//!
//! **The keys are the Host's at each use** (iteration 05, decision C11; BUG-0344). A log the plane
//! composes reads the zone keys the Host holds, off the decision path, once a measure: a member's
//! arrive over `zone.secrets` after it started, and are replaced when its coordinator delivers
//! another. Each decision takes the keys in force once, for its pseudonyms, its commitments and
//! the marker that governs it; a stream whose keys change is marked again before its next record,
//! so every record is governed by a marker that names the keys it was made under.

use permguard_core::encoding::hex;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock};

use permguard_core::Metrics;
use permguard_core::authz::Resource;
use permguard_core::identifier::{HostId, Tenant};
use permguard_core::metrics::{Aggregate, labels};
use permguard_decisions::Commitment;
use permguard_decisions::record::{
    Body, Commitments, GENESIS, Pseudonyms, Record, Stream, VERSION,
};
use permguard_host::composition::{CarriedFrom, StreamPosition, StreamProducer};
use permguard_host::secrets::{ZoneHandle, ZonePurpose};
use permguard_host_core::ids::PlaneId;
use permguard_stream::engine::RecordCodec as _;
use tracing::{error, info, warn};

use super::measure;
use super::record::{Decided, Epoch, Written, decision_body, keeps_permit, marker, now};

const COMPONENT: &str = "data-plane";

/// The bounds a stream's unacknowledged records are held to: `log.spool_bytes`, `log.spool_age`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bounds {
    pub max_bytes: u64,
    pub max_age_secs: u64,
}

/// Every this many measures, each stream is measured whether or not it was written since: what
/// lets the age of an idle stream's oldest unacknowledged batch be seen.
const MEASURE_ALL_EVERY: u64 = 30;

/// A measure older than this is taken again on the decision path: a ticker that stopped never
/// leaves a stream answering on a stale measure.
const MEASURE_STALE_AFTER: std::time::Duration = std::time::Duration::from_secs(10);

/// One stream's pressure as last measured.
struct Measured {
    resource: Resource,
    pressure: Option<&'static str>,
    /// Written since it was last measured.
    written: bool,
    /// When it was measured.
    at: std::time::Instant,
    /// The bytes unacknowledged at the measure, when the producer counts them (BUG-0119).
    unacknowledged: Option<u64>,
    /// When the oldest unacknowledged batch was made, at the measure.
    oldest_at: Option<u64>,
    /// The record bytes this log appended since the measure.
    appended: u64,
    /// The record bytes ever charged against the bound, and those of them whose append ended,
    /// written or not: what a measure that reads the journal beside appends under way leaves
    /// uncounted is told from them (BUG-0119).
    charged: u64,
    settled: u64,
}

impl Measured {
    /// Takes `measured`, read once every append settled by `settled_before` had ended: what was
    /// charged since, or still under way then, may be missing from it, and stays counted.
    fn take(
        &mut self,
        measured: &permguard_host::composition::PressureMeasure,
        settled_before: u64,
    ) {
        self.pressure = measured.verdict;
        self.unacknowledged = measured.unacknowledged_bytes;
        self.oldest_at = measured.oldest_unacknowledged_at;
        self.appended = self.charged.saturating_sub(settled_before);
        self.at = std::time::Instant::now();
    }
}

impl Measured {
    /// Whether what was measured, with what was appended since, may have crossed a bound: the
    /// bytes reach `max_bytes`, or the oldest batch has grown past `max_age_secs`. Then the stream
    /// is measured again before a decision is recorded, never answered on a stale figure.
    fn may_cross(&self, bounds: &Bounds, now: u64) -> bool {
        self.unacknowledged
            .is_some_and(|bytes| bytes.saturating_add(self.appended) >= bounds.max_bytes)
            || self
                .oldest_at
                .is_some_and(|oldest| now.saturating_sub(oldest) >= bounds.max_age_secs)
    }
}

/// The keys one decision is recorded under, taken once for it (BUG-0344): the commitment scheme
/// of its inputs and the zone keys its subjects are pseudonymised with. The record and the marker
/// that governs it are built from the same, so the marker names the keys the record was made
/// under.
#[derive(Debug)]
pub struct RecordKeys {
    pub commitment: Commitment,
    /// `None` where the log names no pseudonym key: a decider pseudonymising with a handle of its
    /// own.
    pub pseudonyms: Option<Arc<ZoneHandle>>,
    /// The zone key handle `commitment` tags with, which each tenant's `ZONE_KEYS` witnesses:
    /// `None` for a commitment fixed at construction.
    witnessed_as: Option<Arc<ZoneHandle>>,
}

impl RecordKeys {
    /// The keys of the Host's zone handles: input tags under `commitment`, one key per ledger at
    /// its version (WP-3.3), and subjects under `pseudonyms`.
    pub fn of(commitment: Arc<ZoneHandle>, pseudonyms: Arc<ZoneHandle>) -> Self {
        Self {
            witnessed_as: Some(Arc::clone(&commitment)),
            commitment: Commitment::with_scoped_mac(
                commitment.version().to_string(),
                move |(tenant, zone, ledger), parts| {
                    commitment.mac(*tenant, zone, &ledger.uuid(), parts)
                },
            ),
            pseudonyms: Some(pseudonyms),
        }
    }
}

/// The zone key handles of `purpose` the Host holds now: `None` without them.
pub type HeldKeys = Box<dyn Fn(ZonePurpose) -> Option<Arc<ZoneHandle>> + Send + Sync>;

/// Witnesses the version of a commitment key in a tenant's `ZONE_KEYS` before its first record of
/// that tenant (WP-3.3): an error refuses the key.
pub type WitnessKeys = Box<dyn Fn(Tenant, &ZoneHandle) -> Result<(), String> + Send + Sync>;

/// The tenants whose `ZONE_KEYS` already witness a version: what a key read again is checked
/// against before any record is made under it.
pub type WitnessedTenants = Box<dyn Fn() -> Vec<Tenant> + Send + Sync>;

/// Where a log that follows the Host reads its keys (iteration 05, decision C11), and where it
/// witnesses them, by tenant (`req1-iam-community.md` Tenants on the volume).
pub struct HostKeys {
    pub held: HeldKeys,
    pub witness: WitnessKeys,
    pub tenants: WitnessedTenants,
}

/// What a log following the Host last read of its keys.
#[derive(Default)]
struct Read {
    /// The handles the keys in force were taken from: the same handles again change nothing.
    commitment: Option<Arc<ZoneHandle>>,
    pseudonyms: Option<Arc<ZoneHandle>>,
    /// The commitment key versions witnessed by this process, by tenant.
    witnessed: std::collections::BTreeSet<(Tenant, String)>,
    /// Why the keys the Host holds now are not used, when a witness refused them.
    refused: Option<String>,
}

/// A log's keys as the Host holds them.
struct Following {
    keys: HostKeys,
    read: Mutex<Read>,
}

/// The keys a marker names, by which a stream is marked again when they change (BUG-0344).
type Named = (Commitments, Option<Pseudonyms>);

/// Where a stream was marked: its run, the sequence the marker took, and the keys it names.
type Mark = ([u8; 16], u64, Named);

/// The writing half of the decision log on the Host's producer.
pub struct HostLog {
    producer: StreamProducer,
    /// This Host, every record's `stream.id`, there in hex.
    host_id: HostId,
    /// The space this log is written in, what its streams are measured under; `None` in none.
    space: Option<PlaneId>,
    epoch: Epoch,
    permit_rate: f64,
    /// The keys a decision is recorded under now; `None` while the Host holds none for it.
    keys: RwLock<Option<Arc<RecordKeys>>>,
    /// Where the keys are read from, for a log that follows the Host's; `None` for keys fixed at
    /// construction.
    following: Option<Following>,
    metrics: Metrics,
    bounds: Bounds,
    /// The run each stream was marked in by this process, the sequence its marker took, and the
    /// keys it names: a record whose stream is in another run, or none yet, or whose keys are
    /// others, is preceded by its marker. So is a record at or before the marker's sequence: the
    /// engine gave it again after a write that did not reach the journal, which wrote neither the
    /// marker nor anything after it (BUG-0430).
    marked: Mutex<BTreeMap<String, Mark>>,
    /// Each stream this log writes, and its pressure as last measured off the decision path.
    pressure: Mutex<BTreeMap<String, Measured>>,
    /// How many measures ran.
    measures: std::sync::atomic::AtomicU64,
}

impl HostLog {
    /// A log appending to `producer` as the Host `host_id`, under `commitment` for good.
    pub fn new(
        producer: StreamProducer,
        host_id: HostId,
        epoch: Epoch,
        commitment: Commitment,
        bounds: Bounds,
        metrics: Metrics,
    ) -> Self {
        let keys = RecordKeys {
            commitment,
            pseudonyms: None,
            witnessed_as: None,
        };
        Self::with_keys(producer, host_id, epoch, Some(keys), None, bounds, metrics)
    }

    /// A log appending to `producer` as the Host `host_id`, under the zone keys `keys` reads as
    /// the Host holds them: none until [`HostLog::refresh_keys`] read them (BUG-0344).
    pub fn following(
        producer: StreamProducer,
        host_id: HostId,
        epoch: Epoch,
        keys: HostKeys,
        bounds: Bounds,
        metrics: Metrics,
    ) -> Self {
        let following = Following {
            keys,
            read: Mutex::new(Read::default()),
        };
        Self::with_keys(
            producer,
            host_id,
            epoch,
            None,
            Some(following),
            bounds,
            metrics,
        )
    }

    fn with_keys(
        producer: StreamProducer,
        host_id: HostId,
        epoch: Epoch,
        keys: Option<RecordKeys>,
        following: Option<Following>,
        bounds: Bounds,
        metrics: Metrics,
    ) -> Self {
        Self {
            producer,
            host_id,
            space: None,
            permit_rate: epoch.sampling.parse().unwrap_or(1.0),
            epoch,
            keys: RwLock::new(keys.map(Arc::new)),
            following,
            metrics,
            bounds,
            marked: Mutex::new(BTreeMap::new()),
            pressure: Mutex::new(BTreeMap::new()),
            measures: std::sync::atomic::AtomicU64::new(0),
        }
    }

    /// This log written in `space`, its streams measured apart from another space's.
    pub fn in_space(mut self, space: PlaneId) -> Self {
        self.space = Some(space);
        self
    }

    /// This log naming, in each marker, the fingerprint of the zone key its subjects are
    /// pseudonymised under (BUG-0344): for keys fixed at construction.
    pub fn with_pseudonyms(mut self, pseudonyms: Option<Arc<ZoneHandle>>) -> Self {
        if let Some(keys) = self
            .keys
            .get_mut()
            .unwrap_or_else(PoisonError::into_inner)
            .as_mut()
            .and_then(Arc::get_mut)
        {
            keys.pseudonyms = pseudonyms;
        }
        self
    }

    /// The keys a decision is recorded under now: `None` while the Host holds none for this log.
    pub fn keys(&self) -> Option<Arc<RecordKeys>> {
        self.keys
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Reads the keys the Host holds now, for a log that follows them: off the decision path, the
    /// version witnessed the first time it is seen in every tenant's `ZONE_KEYS` that holds one
    /// (WP-3.3). The same handles change nothing; others are in force from the next decision, a
    /// commitment key whose version a witness refuses never is, and a Host that holds none leaves
    /// none in force, so no decision is recorded, and none answered, under a key it no longer
    /// holds.
    pub fn refresh_keys(&self) {
        let Some(following) = &self.following else {
            return;
        };
        let commitment = (following.keys.held)(ZonePurpose::DecisionCommitment);
        let pseudonyms = (following.keys.held)(ZonePurpose::AuditPseudonym);
        let mut read = lock(&following.read);
        if same(&read.commitment, &commitment) && same(&read.pseudonyms, &pseudonyms) {
            return;
        }
        read.commitment.clone_from(&commitment);
        read.pseudonyms.clone_from(&pseudonyms);
        let in_force = match (commitment, pseudonyms) {
            (Some(commitment), Some(pseudonyms)) => {
                for tenant in (following.keys.tenants)() {
                    if let Err(refused) = witnessed(following, &mut read, tenant, &commitment) {
                        self.refuse(&mut read, refused);
                        return;
                    }
                }
                Some(Arc::new(RecordKeys::of(commitment, pseudonyms)))
            }
            _ => None,
        };
        read.refused = None;
        let previous = self.keys();
        if versions(previous.as_deref()) != versions(in_force.as_deref()) {
            let (commitment, pseudonyms) = versions(in_force.as_deref());
            info!(
                event.name = "decisions.zone_keys",
                component = COMPONENT,
                commitment = commitment.as_deref().unwrap_or("none"),
                pseudonyms = pseudonyms.as_deref().unwrap_or("none"),
                "the decision log records under the zone keys the Host holds now"
            );
        }
        *self.keys.write().unwrap_or_else(PoisonError::into_inner) = in_force;
    }

    /// Refuses the keys the Host holds for `refused`: none in force, and none until they change.
    fn refuse(&self, read: &mut Read, refused: String) {
        error!(
            event.name = "decisions.zone_key_refused",
            component = COMPONENT,
            error = refused.as_str(),
            "the zone key the Host holds is refused for the decision log: no decision is \
             recorded until it is replaced"
        );
        read.refused = Some(refused);
        *self.keys.write().unwrap_or_else(PoisonError::into_inner) = None;
    }

    /// Witnesses the commitment key of `keys` in `tenant`'s `ZONE_KEYS` before the first record of
    /// that tenant under it: the reason, when a witness refuses it, and then that key, when it is
    /// the one in force, is in force no more.
    fn witness_for(&self, tenant: Tenant, keys: &RecordKeys) -> Option<String> {
        let following = self.following.as_ref()?;
        let commitment = keys.witnessed_as.as_ref()?;
        let mut read = lock(&following.read);
        let refused = witnessed(following, &mut read, tenant, commitment).err()?;
        if read
            .commitment
            .as_ref()
            .is_some_and(|held| Arc::ptr_eq(held, commitment))
        {
            self.refuse(&mut read, refused.clone());
        }
        Some(refused)
    }

    /// Why the zone keys the Host holds are not used, when a witness refused them.
    pub fn key_refusal(&self) -> Option<String> {
        self.following
            .as_ref()
            .and_then(|following| lock(&following.read).refused.clone())
    }

    /// Records one decision, answering once it is durable.
    ///
    /// Never touches the network: the append and the flush covering it are the Host's, on this
    /// volume. A permit sampled out writes nothing; a denial or an error is never sampled.
    pub fn record(&self, decided: &Decided<'_>) -> Result<Written, String> {
        self.record_located(decided).map(|(written, _)| written)
    }

    /// Records one decision as [`HostLog::record`] does, and says where a written record sits:
    /// this Host, the run and the sequence the engine gave it (WP-6.6).
    pub fn record_located(
        &self,
        decided: &Decided<'_>,
    ) -> Result<(Written, Option<permguard_languages::attestation::Position>), String> {
        if decided.permit && !keeps_permit(self.permit_rate, decided.id) {
            self.metrics.count(&measure::SAMPLED_OUT, &[]);
            return Ok((Written::SampledOut, None));
        }
        // The keys the decider pseudonymised under, or those in force: one set for the record
        // and its marker (BUG-0344).
        let Some(keys) = decided.keys.clone().or_else(|| self.keys()) else {
            return Ok((Written::Refused(NO_ZONE_KEYS.to_owned()), None));
        };
        // The tenant's `ZONE_KEYS` witnesses the version before the first record of the tenant.
        if let Some(refused) = self.witness_for(decided.tenant, &keys) {
            return Ok((Written::Refused(refused), None));
        }
        let resource =
            crate::authz::gate::ledger_resource(decided.tenant, decided.zone_id, decided.ledger_id);
        let key = resource.to_string();
        if let Some(reason) = self.pressure_of(&resource, &key) {
            return Ok((Written::Refused(reason.to_owned()), None));
        }
        // Built before the engine's lock is taken: only the position is filled in under it.
        let marker = marker(
            &self.epoch,
            &keys.commitment,
            keys.pseudonyms.as_deref(),
            Some(&decided.scope()),
            None,
        );
        let named: Named = (marker.commitments.clone(), marker.pseudonyms.clone());
        let marker_body = Body::Marker(Box::new(marker));
        let decision_body = decision_body(&self.epoch, &keys.commitment, decided);
        let mut marked_now = false;
        // Set when the bound refuses the record under the engine's lock (BUG-0119).
        let mut full = false;
        // What this append charged against the bound, settled once it ends.
        let mut charged = 0;
        let appended = self.producer.append_with(&resource, &mut |position| {
            let mut marked = lock(&self.marked);
            let marker = marked.get(&key).is_none_or(|(run, at, keys)| {
                *run != position.run_id || *at >= position.seq || *keys != named
            });
            let instance = hex(&position.run_id);
            let mut seq = position.seq;
            let mut prev = previous(&position);
            let mut records = Vec::with_capacity(2);
            if marker {
                let bytes = self.encode(Record {
                    v: VERSION,
                    stream: Stream::new(self.host_id.hex(), instance.clone()),
                    seq,
                    prev,
                    at: now(),
                    body: marker_body.clone(),
                })?;
                prev = format!(
                    "sha256:{}",
                    hex(&permguard_stream::engine::record_digest(
                        permguard_core::domains::digest::DECISION_RECORD,
                        &bytes,
                    ))
                );
                seq += 1;
                records.push(bytes);
            }
            records.push(self.encode(Record {
                v: VERSION,
                stream: Stream::new(self.host_id.hex(), instance),
                seq,
                prev,
                at: decided.at.clone(),
                body: decision_body.clone(),
            })?);
            // The bound, checked and charged here, under the engine's lock: appends to one
            // stream pass through it one at a time, so concurrent decisions each see what the
            // ones before them appended, and the first refusal comes at most one record past the
            // bound however many ask at once (BUG-0119).
            let length: u64 = records.iter().map(|record| record.len() as u64).sum();
            if let Some(held) = lock(&self.pressure).get_mut(&key) {
                if held.unacknowledged.is_some_and(|bytes| {
                    bytes.saturating_add(held.appended) >= self.bounds.max_bytes
                }) {
                    full = true;
                    return Err(permguard_core::codes::stream::SPOOL_FULL.to_owned());
                }
                held.written = true;
                held.appended = held.appended.saturating_add(length);
                held.charged = held.charged.saturating_add(length);
                charged = length;
            }
            // Taken only once every record is built and checked: past this point the engine
            // gives them their sequences, or stops the stream.
            if marker {
                marked.insert(key.clone(), (position.run_id, position.seq, named.clone()));
            }
            marked_now = marker;
            Ok(records)
        });
        if charged > 0
            && let Some(held) = lock(&self.pressure).get_mut(&key)
        {
            held.settled = held.settled.saturating_add(charged);
        }
        let receipt = match appended {
            Ok(receipt) => receipt,
            Err(_) if full => {
                return Ok((
                    Written::Refused(permguard_core::codes::stream::SPOOL_FULL.to_owned()),
                    None,
                ));
            }
            Err(error) => {
                // Measured at the next tick, whatever stopped the append before its records were
                // built, a run that could not be opened among others: a stream that stopped holds
                // the plane's readiness from that measure (BUG-0430).
                if let Some(held) = lock(&self.pressure).get_mut(&key) {
                    held.written = true;
                }
                return Err(error);
            }
        };
        if marked_now {
            self.metrics
                .count(&measure::WRITTEN, &[(labels::KIND, "marker")]);
        }
        self.metrics
            .count(&measure::WRITTEN, &[(labels::KIND, "decision")]);

        Ok((
            Written::Recorded { seq: receipt.seq },
            Some(permguard_languages::attestation::Position {
                host_id: self.host_id,
                run: hex(&receipt.run_id),
                sequence: receipt.seq.to_string(),
            }),
        ))
    }

    /// Measures the pressure of the streams this log writes: what the decision path reads.
    ///
    /// Off the decision path, on a cadence: the measure reads the stream's journal, so it reads
    /// those written since the last measure and those under pressure, and every stream every
    /// [`MEASURE_ALL_EVERY`] measures. A stream whose pressure cannot be measured refuses its
    /// decisions until it can.
    pub fn measure(&self) {
        let all = self
            .measures
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            .is_multiple_of(MEASURE_ALL_EVERY);
        let streams: Vec<(String, Resource, u64)> = lock(&self.pressure)
            .iter_mut()
            .filter(|(_, held)| all || held.written || held.pressure.is_some())
            .map(|(key, held)| {
                held.written = false;
                (key.clone(), held.resource.clone(), held.settled)
            })
            .collect();
        for (key, resource, settled) in streams {
            let measured = self.measured(&resource);
            if let Some(held) = lock(&self.pressure).get_mut(&key) {
                held.take(&measured, settled);
            }
            self.publish_spool(&key, &measured);
        }
    }

    /// Publishes what `measured` found the stream of `key` holding unacknowledged: the gauge is
    /// the fullest stream's, each stream bounded on its own.
    fn publish_spool(&self, key: &str, measured: &permguard_host::composition::PressureMeasure) {
        let stream = self.space.map_or_else(
            || key.to_owned(),
            |space| permguard_host::composition::Spool::stream(space, key),
        );
        match measured.unacknowledged_bytes {
            Some(bytes) => self.metrics.set_aggregated(
                &measure::SPOOL_BYTES,
                Aggregate::Max,
                &stream,
                bytes as f64,
            ),
            None => {
                self.metrics
                    .forget_aggregated(&measure::SPOOL_BYTES, Aggregate::Max, &stream);
            }
        }
    }

    /// Why this log records no decision at all, as last measured: every stream it writes refuses
    /// its decisions, past `spool.bytes` or `spool.age`, or unmeasurable, a stream a failed write
    /// stopped among them (BUG-0417, BUG-0430). `None` while one of them still records, and
    /// before any decision was recorded.
    pub fn unrecordable(&self) -> Option<String> {
        if self.following.is_some() && self.keys().is_none() {
            return Some(match self.key_refusal() {
                Some(refused) => format!("{NO_ZONE_KEYS}: {refused}"),
                None => format!(
                    "{NO_ZONE_KEYS}: a member receives its coordinator's over `zone.secrets`, a \
                     Data Plane beside its Control Plane derives them from that space's zone roots"
                ),
            });
        }
        let pressure = lock(&self.pressure);
        let mut reasons = std::collections::BTreeSet::new();
        for held in pressure.values() {
            reasons.insert(held.pressure?);
        }
        if reasons.is_empty() {
            return None;
        }
        Some(format!(
            "every decision stream this plane writes refuses its decisions ({}): `spool_full` and \
             `spool_age` end once its coordinator acknowledges them, `store_unavailable` once the \
             stream can be measured again: by itself once its volume has room when a write was \
             refused for want of space, after a restart when a write failed otherwise \
             (`decisions.pressure_unknown`)",
            reasons.into_iter().collect::<Vec<_>>().join(", ")
        ))
    }

    /// The pressure of the stream of `resource` as last measured, measured now the first time
    /// this log sees it or when the last measure is stale: a plane restarted beside a stream
    /// already past its bounds refuses from its first decision.
    fn pressure_of(&self, resource: &Resource, key: &str) -> Option<&'static str> {
        if let Some(held) = lock(&self.pressure).get(key)
            && held.at.elapsed() < MEASURE_STALE_AFTER
            && (held.pressure.is_some()
                || !held.may_cross(&self.bounds, permguard_core::time::unix_now()))
        {
            return held.pressure;
        }
        let settled = lock(&self.pressure).get(key).map_or(0, |held| held.settled);
        let measured = self.measured(resource);
        self.publish_spool(key, &measured);
        let mut pressure = lock(&self.pressure);
        let held = pressure.entry(key.to_owned()).or_insert_with(|| Measured {
            resource: resource.clone(),
            pressure: measured.verdict,
            written: false,
            at: std::time::Instant::now(),
            unacknowledged: None,
            oldest_at: None,
            appended: 0,
            charged: 0,
            settled: 0,
        });
        held.take(&measured, settled);
        held.pressure
    }

    fn measured(&self, resource: &Resource) -> permguard_host::composition::PressureMeasure {
        match self.producer.measure_pressure(
            resource,
            self.bounds.max_bytes,
            self.bounds.max_age_secs,
        ) {
            Ok(measured) => measured,
            Err(error) => {
                warn!(
                    event.name = "decisions.pressure_unknown",
                    component = COMPONENT,
                    error = error.as_str(),
                    "the decision stream's pressure cannot be measured: its decisions are refused \
                     until it can"
                );
                permguard_host::composition::PressureMeasure {
                    verdict: Some(permguard_core::codes::stream::STORE_UNAVAILABLE),
                    ..Default::default()
                }
            }
        }
    }

    /// A record's canonical bytes, checked exactly as `Producer::check` checks them (the same
    /// codec, the same bound), so a record this log built is never refused after its position
    /// was taken and its run marked: the two must change together.
    fn encode(&self, record: Record) -> Result<Vec<u8>, String> {
        let codec = permguard_decisions::stream::Codec;
        let value = record.to_value().map_err(|error| error.to_string())?;
        let bytes = codec.encode(&value)?;
        let limit = permguard_decisions::stream::descriptor().max_record_bytes;
        if bytes.len() as u64 > u64::from(limit) {
            return Err(format!(
                "a decision record of {} bytes; the stream takes up to {limit}",
                bytes.len()
            ));
        }
        if codec.encode(&codec.decode(&bytes)?)? != bytes {
            return Err("a decision record that is not its canonical encoding".to_owned());
        }
        Ok(bytes)
    }
}

impl super::DecisionRecorder for HostLog {
    fn record(&self, decided: &Decided<'_>) -> Result<Written, String> {
        HostLog::record(self, decided)
    }

    fn keys(&self) -> Option<Arc<RecordKeys>> {
        HostLog::keys(self)
    }

    fn record_located(
        &self,
        decided: &Decided<'_>,
    ) -> Result<(Written, Option<permguard_languages::attestation::Position>), String> {
        HostLog::record_located(self, decided)
    }

    fn refuses_unrecorded(&self) -> bool {
        true
    }
}

/// Why a decision is not recorded while the Host holds no zone keys for it.
const NO_ZONE_KEYS: &str = "the Host holds no zone keys for this plane's decision records";

/// Witnesses `commitment`'s version in `tenant`'s `ZONE_KEYS` the first time this process sees the
/// pair, through `following`'s witness.
fn witnessed(
    following: &Following,
    read: &mut Read,
    tenant: Tenant,
    commitment: &ZoneHandle,
) -> Result<(), String> {
    let witnessed = (tenant, commitment.version().to_string());
    if read.witnessed.contains(&witnessed) {
        return Ok(());
    }
    (following.keys.witness)(tenant, commitment)?;
    read.witnessed.insert(witnessed);
    Ok(())
}

/// Whether two reads hold the same handle, or none.
fn same(held: &Option<Arc<ZoneHandle>>, now: &Option<Arc<ZoneHandle>>) -> bool {
    match (held, now) {
        (Some(held), Some(now)) => Arc::ptr_eq(held, now),
        (None, None) => true,
        _ => false,
    }
}

/// The versions of the commitment key and of the pseudonym key of `keys`, for a log line.
fn versions(keys: Option<&RecordKeys>) -> (Option<String>, Option<String>) {
    (
        keys.map(|keys| keys.commitment.version().to_owned()),
        keys.and_then(|keys| keys.pseudonyms.as_ref())
            .map(|handle| handle.version().to_string()),
    )
}

/// The `prev` a record at `position` names: the genesis digest at a run's first sequence.
/// A decision record's `bytes`, rewritten for `position` (BUG-0115): its stream's instance, its
/// sequence and its predecessor those of the new place, `stream.carried_from` the place it was
/// first written (BUG-0398), everything else as it was.
pub(crate) fn rebase_decision(
    bytes: &[u8],
    position: StreamPosition,
    from: CarriedFrom,
) -> Result<Vec<u8>, String> {
    let codec = permguard_decisions::stream::Codec;
    let mut value = codec.decode(bytes)?;
    let stream = value
        .get_mut("stream")
        .and_then(serde_json::Value::as_object_mut)
        .ok_or("a decision record names no stream")?;
    stream.insert(
        "instance".to_owned(),
        serde_json::Value::from(hex(&position.run_id)),
    );
    stream.insert(
        "carried_from".to_owned(),
        serde_json::json!({ "instance": hex(&from.run_id), "seq": from.seq }),
    );
    let object = value
        .as_object_mut()
        .ok_or("a decision record is an object")?;
    object.insert("seq".to_owned(), serde_json::Value::from(position.seq));
    object.insert(
        "prev".to_owned(),
        serde_json::Value::from(previous(&position)),
    );
    codec.encode(&value)
}

fn previous(position: &StreamPosition) -> String {
    if position.seq == 1 {
        GENESIS.to_owned()
    } else {
        format!("sha256:{}", hex(&position.prev))
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod carry_tests {
    #![allow(clippy::expect_used)]

    use super::*;

    /// BUG-0115: a decision record carried into a fenced run is rewritten for its new place
    /// alone: its stream's instance, its sequence and its predecessor; it names the place it was
    /// first written, `stream.carried_from` (BUG-0398).
    #[test]
    fn a_carried_decision_record_changes_only_its_place() {
        let vectors: serde_json::Value = serde_json::from_str(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../contracts/vectors/evidence.json"
        )))
        .expect("the vectors");
        let original = vectors["decision_record"][0]["record"].clone();
        let codec = permguard_decisions::stream::Codec;
        let bytes = codec.encode(&original).expect("encodes");
        let position = StreamPosition {
            run_id: [7; 16],
            seq: 4,
            prev: [2; 32],
        };
        let carried = codec
            .decode(
                &rebase_decision(
                    &bytes,
                    position,
                    CarriedFrom {
                        run_id: [3; 16],
                        seq: 9,
                    },
                )
                .expect("rebased"),
            )
            .expect("decodes");
        assert_eq!(carried["stream"]["instance"], hex(&[7; 16]));
        assert_eq!(
            carried["stream"]["carried_from"],
            serde_json::json!({ "instance": hex(&[3; 16]), "seq": 9 })
        );
        // What a carry that goes on knows its last copy by.
        let place = |seq| permguard_host::composition::CarriedFrom {
            run_id: [3; 16],
            seq,
        };
        assert!(codec.is_carried_from(&carried, place(9)));
        assert!(!codec.is_carried_from(&carried, place(8)));
        assert!(!codec.is_carried_from(&original, place(9)));
        assert_eq!(carried["seq"], 4);
        assert_eq!(carried["prev"], format!("sha256:{}", hex(&[2; 32])));
        for member in ["kind", "pdp", "sampling", "commitments", "at"] {
            assert_eq!(carried[member], original[member], "{member}");
        }
        assert_eq!(carried["stream"]["id"], original["stream"]["id"]);
    }
}

#[cfg(test)]
mod pressure_tests {
    #![allow(clippy::expect_used)]

    use permguard_host::composition::{BuildRecords, StreamAppender, StreamReceipt};

    use super::*;
    use permguard_core::identifier::{LedgerId, ZoneId};

    /// A producer whose streams are past their bounds, or unmeasurable, as the test says.
    #[derive(Default)]
    struct Pressed(Mutex<BTreeMap<String, Result<&'static str, String>>>);

    impl StreamAppender for Pressed {
        fn append(&self, _: &Resource, _: &[u8]) -> Result<StreamReceipt, String> {
            Err("not in this test".to_owned())
        }

        fn append_with(&self, _: &Resource, _: BuildRecords<'_>) -> Result<StreamReceipt, String> {
            Err("not in this test".to_owned())
        }

        fn pressure(
            &self,
            resource: &Resource,
            _: u64,
            _: u64,
        ) -> Result<Option<&'static str>, String> {
            lock(&self.0)
                .get(&resource.to_string())
                .cloned()
                .transpose()
        }
    }

    /// BUG-0417: the log records no decision only while every stream it writes refuses its
    /// decisions; one stream recording, or one acknowledged again, is enough to record.
    #[test]
    fn a_log_records_no_decision_only_while_every_stream_refuses() {
        let pressed = Arc::new(Pressed::default());
        let log = HostLog::new(
            StreamProducer::over(pressed.clone()),
            HostId::from_bytes([1; 16]),
            Epoch {
                version: "test".to_owned(),
                build: None,
                engines: BTreeMap::new(),
                sampling: "1".to_owned(),
            },
            Commitment::new(*b"key", "v1"),
            Bounds {
                max_bytes: 1,
                max_age_secs: 1,
            },
            Metrics::none(),
        );
        let one = crate::authz::gate::ledger_resource(
            permguard_core::identifier::Tenant::Platform,
            ZoneId::from_bytes([0xa1; 16]),
            LedgerId::from_bytes([0xbc; 16]),
        );
        let two = crate::authz::gate::ledger_resource(
            permguard_core::identifier::Tenant::Platform,
            ZoneId::from_bytes([0xa1; 16]),
            LedgerId::from_bytes([0xbd; 16]),
        );
        assert_eq!(log.unrecordable(), None, "nothing recorded yet");

        let full = permguard_core::codes::stream::SPOOL_FULL;
        lock(&pressed.0).insert(one.to_string(), Ok(full));
        assert_eq!(log.pressure_of(&one, &one.to_string()), Some(full));
        assert!(
            log.unrecordable()
                .is_some_and(|reason| reason.contains(full)),
            "its only stream refuses"
        );

        assert_eq!(log.pressure_of(&two, &two.to_string()), None);
        assert_eq!(log.unrecordable(), None, "another stream still records");

        lock(&pressed.0).insert(two.to_string(), Err("the stream stopped".to_owned()));
        log.measure();
        assert!(
            log.unrecordable().is_some_and(
                |reason| reason.contains(permguard_core::codes::stream::STORE_UNAVAILABLE)
            ),
            "every stream refuses, one past its bounds and one stopped"
        );

        lock(&pressed.0).remove(&one.to_string());
        log.measure();
        assert_eq!(
            log.unrecordable(),
            None,
            "one stream was acknowledged again"
        );
    }

    /// A producer whose streams hold the unacknowledged bytes the test says.
    #[derive(Default)]
    struct Holding(Mutex<BTreeMap<String, u64>>);

    impl StreamAppender for Holding {
        fn append(&self, _: &Resource, _: &[u8]) -> Result<StreamReceipt, String> {
            Err("not in this test".to_owned())
        }

        fn append_with(&self, _: &Resource, _: BuildRecords<'_>) -> Result<StreamReceipt, String> {
            Err("not in this test".to_owned())
        }

        fn pressure(&self, _: &Resource, _: u64, _: u64) -> Result<Option<&'static str>, String> {
            Ok(None)
        }

        fn measure_pressure(
            &self,
            resource: &Resource,
            _: u64,
            _: u64,
        ) -> Result<permguard_host::composition::PressureMeasure, String> {
            Ok(permguard_host::composition::PressureMeasure {
                verdict: None,
                unacknowledged_bytes: lock(&self.0).get(&resource.to_string()).copied(),
                oldest_unacknowledged_at: None,
            })
        }
    }

    /// `permguard_decisions_spool_bytes`, which the `spool_headroom` objective is measured
    /// against, reads the fullest stream's unacknowledged bytes at every measure, and falls with
    /// it once its Control Plane acknowledges.
    #[test]
    fn the_spool_gauge_reads_the_fullest_stream_at_every_measure() {
        use permguard_core::Recorder as _;

        let holding = Arc::new(Holding::default());
        let registry = Arc::new(permguard_std::metrics::Registry::new());
        let log = HostLog::new(
            StreamProducer::over(holding.clone()),
            HostId::from_bytes([1; 16]),
            Epoch {
                version: "test".to_owned(),
                build: None,
                engines: BTreeMap::new(),
                sampling: "1".to_owned(),
            },
            Commitment::new(*b"key", "v1"),
            Bounds {
                max_bytes: 1_000_000,
                max_age_secs: 3_600,
            },
            Metrics::new(Arc::clone(&registry) as Arc<dyn permguard_core::Recorder>),
        );
        let spool = || -> Vec<f64> {
            registry
                .snapshot()
                .into_iter()
                .filter(|sample| sample.metric.name() == measure::SPOOL_BYTES.name())
                .filter_map(|sample| match sample.reading {
                    permguard_core::metrics::Reading::Value(value) => Some(value),
                    permguard_core::metrics::Reading::Distribution { .. } => None,
                })
                .collect()
        };
        let resource = |ledger: u8| {
            crate::authz::gate::ledger_resource(
                permguard_core::identifier::Tenant::Platform,
                ZoneId::from_bytes([0xa1; 16]),
                LedgerId::from_bytes([ledger; 16]),
            )
        };
        let (one, two) = (resource(1), resource(2));
        lock(&holding.0).insert(one.to_string(), 4_096);
        lock(&holding.0).insert(two.to_string(), 512);
        assert_eq!(log.pressure_of(&one, &one.to_string()), None);
        assert_eq!(log.pressure_of(&two, &two.to_string()), None);
        assert_eq!(spool(), vec![4_096.0], "the fullest of the two streams");

        lock(&holding.0).insert(one.to_string(), 0);
        if let Some(held) = lock(&log.pressure).get_mut(&one.to_string()) {
            held.written = true;
        }
        log.measure();
        assert_eq!(
            spool(),
            vec![512.0],
            "acknowledged, the other is the fullest"
        );
    }

    /// Two Data Planes of one Host (`req1-iam-community.md` Host) that hold the decisions of one
    /// ledger: each space's spool is measured apart, and the gauge reads the fullest of both.
    #[test]
    fn each_space_measures_a_spool_of_its_own() {
        use permguard_core::Recorder as _;

        let registry = Arc::new(permguard_std::metrics::Registry::new());
        let metrics = Metrics::new(Arc::clone(&registry) as Arc<dyn permguard_core::Recorder>);
        let ledger = crate::authz::gate::ledger_resource(
            permguard_core::identifier::Tenant::Platform,
            ZoneId::from_bytes([0xa1; 16]),
            LedgerId::from_bytes([1; 16]),
        );
        let spaces = [PlaneId::from_bytes([1; 16]), PlaneId::from_bytes([2; 16])];
        for (space, held) in spaces.into_iter().zip([4_096, 512]) {
            let holding = Arc::new(Holding::default());
            lock(&holding.0).insert(ledger.to_string(), held);
            let log = HostLog::new(
                StreamProducer::over(holding),
                HostId::from_bytes([1; 16]),
                Epoch {
                    version: "test".to_owned(),
                    build: None,
                    engines: BTreeMap::new(),
                    sampling: "1".to_owned(),
                },
                Commitment::new(*b"key", "v1"),
                Bounds {
                    max_bytes: 1_000_000,
                    max_age_secs: 3_600,
                },
                metrics.clone(),
            )
            .in_space(space);
            assert_eq!(log.pressure_of(&ledger, &ledger.to_string()), None);
        }

        let spool = permguard_host::composition::Spool {
            gauge: measure::SPOOL_BYTES,
            bytes: 1_000_000,
            age: std::time::Duration::from_secs(3_600),
        };
        assert_eq!(
            spaces.map(|space| spool.held(&metrics, Some(space))),
            [Some(4_096.0), Some(512.0)]
        );
        assert_eq!(spool.held(&metrics, None), Some(4_096.0));
        let read: Vec<_> = registry
            .snapshot()
            .into_iter()
            .filter(|sample| sample.metric.name() == measure::SPOOL_BYTES.name())
            .map(|sample| sample.reading)
            .collect();
        assert!(
            matches!(read[..], [permguard_core::metrics::Reading::Value(4_096.0)]),
            "{read:?}"
        );
    }

    /// BUG-0119: a measure that reads the journal while an append is under way may miss its
    /// record; the bytes that append charged stay counted until a measure taken after it ended.
    #[test]
    fn an_append_under_way_across_a_measure_stays_counted() {
        let log = HostLog::new(
            StreamProducer::over(Arc::new(Pressed::default())),
            HostId::from_bytes([1; 16]),
            Epoch {
                version: "test".to_owned(),
                build: None,
                engines: BTreeMap::new(),
                sampling: "1".to_owned(),
            },
            Commitment::new(*b"key", "v1"),
            Bounds {
                max_bytes: 1,
                max_age_secs: 1,
            },
            Metrics::none(),
        );
        let one = crate::authz::gate::ledger_resource(
            permguard_core::identifier::Tenant::Platform,
            ZoneId::from_bytes([0xa1; 16]),
            LedgerId::from_bytes([0xbc; 16]),
        );
        assert_eq!(log.pressure_of(&one, &one.to_string()), None);
        let appended = |log: &HostLog| lock(&log.pressure)[&one.to_string()].appended;
        // Two appends charged; the first ended, the second is still under way.
        if let Some(held) = lock(&log.pressure).get_mut(&one.to_string()) {
            held.written = true;
            held.charged = 300;
            held.appended = 300;
            held.settled = 100;
        }
        log.measure();
        assert_eq!(appended(&log), 200, "the append under way is not dropped");
        // It ended: the next measure read it from the journal.
        if let Some(held) = lock(&log.pressure).get_mut(&one.to_string()) {
            held.written = true;
            held.settled = 300;
        }
        log.measure();
        assert_eq!(appended(&log), 0, "what ended is the journal's to count");
    }
}

#[cfg(test)]
mod key_tests {
    #![allow(clippy::expect_used)]

    use permguard_host::composition::{BuildRecords, StreamAppender, StreamReceipt};
    use permguard_host::secrets::{Coordinator, KeyVersion, Root, ZoneKeyring};

    use super::*;
    use permguard_core::identifier::{LedgerId, ZoneId};

    const ZONE: ZoneId = ZoneId::from_bytes([2; 16]);
    const LEDGER: LedgerId = LedgerId::from_bytes([3; 16]);

    /// One run of one stream, kept in memory: each record built at the next sequence, chained to
    /// the one before as the Host's engine chains it.
    #[derive(Default)]
    struct Journal(Mutex<(u64, [u8; 32], Vec<Vec<u8>>)>);

    impl StreamAppender for Journal {
        fn append(&self, _: &Resource, _: &[u8]) -> Result<StreamReceipt, String> {
            Err("not in this test".to_owned())
        }

        fn append_with(
            &self,
            _: &Resource,
            build: BuildRecords<'_>,
        ) -> Result<StreamReceipt, String> {
            let mut journal = lock(&self.0);
            let (seq, prev, records) = &mut *journal;
            let built = build(StreamPosition {
                run_id: [7; 16],
                seq: *seq + 1,
                prev: *prev,
            })?;
            for record in built {
                *seq += 1;
                *prev = permguard_stream::engine::record_digest(
                    permguard_core::domains::digest::DECISION_RECORD,
                    &record,
                );
                records.push(record);
            }
            Ok(StreamReceipt {
                run_id: [7; 16],
                seq: *seq,
            })
        }

        fn pressure(&self, _: &Resource, _: u64, _: u64) -> Result<Option<&'static str>, String> {
            Ok(None)
        }
    }

    impl Journal {
        fn records(&self) -> Vec<serde_json::Value> {
            lock(&self.0)
                .2
                .iter()
                .map(|bytes| serde_json::from_slice(bytes).expect("a record"))
                .collect()
        }

        fn markers(&self) -> Vec<serde_json::Value> {
            self.records()
                .into_iter()
                .filter(|record| record["kind"] == "marker")
                .collect()
        }
    }

    fn coordinator(material: u8, version: u64) -> Coordinator {
        Coordinator::of_root(
            Root::from_material(
                &[material; 32],
                KeyVersion::new(version).expect("a version"),
            )
            .expect("a root"),
            HostId::from_bytes([1; 16]),
        )
    }

    /// Holds in `keyring` the keys of both purposes `coordinator` derives, as new handles.
    fn hold(keyring: &ZoneKeyring, coordinator: &Coordinator) {
        keyring.replace(vec![
            ZoneHandle::coordinated(ZonePurpose::DecisionCommitment, coordinator.clone()),
            ZoneHandle::coordinated(ZonePurpose::AuditPseudonym, coordinator.clone()),
        ]);
    }

    /// A log over `journal` following `keyring`, whose witness refuses the version `refused`.
    fn following(journal: &Arc<Journal>, keyring: &Arc<ZoneKeyring>, refused: &str) -> HostLog {
        let held = Arc::clone(keyring);
        let refused = refused.to_owned();
        HostLog::following(
            StreamProducer::over(Arc::clone(journal) as Arc<dyn StreamAppender>),
            HostId::from_bytes([1; 16]),
            Epoch {
                version: "test".to_owned(),
                build: None,
                engines: BTreeMap::new(),
                sampling: "1.0".to_owned(),
            },
            HostKeys {
                held: Box::new(move |purpose| held.get(purpose)),
                witness: Box::new(move |_, keys| {
                    if keys.version().to_string() == refused {
                        Err(format!(
                            "the zone key version `{refused}` names another key"
                        ))
                    } else {
                        Ok(())
                    }
                }),
                // The tenant this suite records for already holds a witness.
                tenants: Box::new(|| vec![permguard_core::identifier::Tenant::Platform]),
            },
            Bounds {
                max_bytes: 1 << 30,
                max_age_secs: 3600,
            },
            Metrics::none(),
        )
    }

    fn decided<'a>(id: &'a str, keys: Option<Arc<RecordKeys>>) -> Decided<'a> {
        Decided {
            tenant: permguard_core::identifier::Tenant::Platform,
            id,
            at: "2026-12-13T10:00:00Z".to_owned(),
            zone: "acme",
            ledger: "main-ledger",
            zone_id: ZONE,
            ledger_id: LEDGER,
            commit: "sha256:ec1773bf",
            counter: 3,
            profile: "default",
            subject: ("User".to_owned(), "v1:9f2c".to_owned()),
            subject_properties: None,
            resource: ("Document".to_owned(), "budget".to_owned()),
            resource_properties: None,
            included_context: None,
            action: "read".to_owned(),
            principal: None,
            context: Some(serde_json::json!({"ip": "10.0.0.1"})),
            partition_inputs: None,
            absent_inputs: Vec::new(),
            permit: false,
            outcome: permguard_decisions::record::Outcome::Deny,
            causes: Vec::new(),
            policies: Vec::new(),
            reason: "deny".to_owned(),
            trace: None,
            request_id: None,
            latency_us: 1,
            event: None,
            interface: None,
            actor: None,
            question: None,
            descriptors: BTreeMap::new(),
            token_status: None,
            keys,
        }
    }

    fn recorded(log: &HostLog, id: &str) -> Written {
        log.record(&decided(id, None)).expect("recorded")
    }

    /// The commitment and pseudonym fingerprints a marker names.
    fn fingerprints(marker: &serde_json::Value) -> (String, String) {
        (
            marker["commitments"]["key_fingerprint"]
                .as_str()
                .expect("a commitment fingerprint")
                .to_owned(),
            marker["pseudonyms"]["key_fingerprint"]
                .as_str()
                .expect("a pseudonym fingerprint")
                .to_owned(),
        )
    }

    /// The fingerprints of what `coordinator` derives for the test's zone and ledger.
    fn of(coordinator: &Coordinator) -> (String, String) {
        let tags = ZoneHandle::coordinated(ZonePurpose::DecisionCommitment, coordinator.clone());
        let subjects = ZoneHandle::coordinated(ZonePurpose::AuditPseudonym, coordinator.clone());
        (
            tags.fingerprint(
                permguard_core::identifier::Tenant::Platform,
                &ZONE,
                &LEDGER.uuid(),
            )
            .expect("a key"),
            subjects
                .fingerprint(
                    permguard_core::identifier::Tenant::Platform,
                    &ZONE,
                    &ZONE.uuid(),
                )
                .expect("a key"),
        )
    }

    /// BUG-0344: a log that follows the Host records nothing while the Host holds no zone keys,
    /// and says why; once they are held its marker names them by fingerprint; the same keys again,
    /// even as new handles, mark nothing; other material under the same version, and a rotation,
    /// mark the run again before the next record, which still chains and verifies.
    #[test]
    fn a_log_following_the_host_marks_its_run_again_when_the_keys_change() {
        let journal = Arc::new(Journal::default());
        let keyring = Arc::new(ZoneKeyring::default());
        let log = following(&journal, &keyring, "v9");

        log.refresh_keys();
        assert!(log.keys().is_none());
        assert!(
            log.unrecordable().is_some_and(
                |reason| reason.contains(NO_ZONE_KEYS) && reason.contains("zone.secrets")
            ),
            "{:?}",
            log.unrecordable()
        );
        assert_eq!(
            recorded(&log, "d-0"),
            Written::Refused(NO_ZONE_KEYS.to_owned()),
            "nothing recorded without the zone's keys"
        );
        assert!(journal.records().is_empty());

        // The keys a member received: recorded under them, the marker naming them.
        let first = coordinator(9, 1);
        hold(&keyring, &first);
        log.refresh_keys();
        assert_eq!(log.unrecordable(), None);
        assert!(matches!(recorded(&log, "d-1"), Written::Recorded { .. }));
        assert_eq!(journal.markers().len(), 1);
        assert_eq!(fingerprints(&journal.markers()[0]), of(&first));
        assert_eq!(journal.markers()[0]["pseudonyms"]["key_version"], "v1");

        // The same keys reloaded as new handles: no new marker.
        hold(&keyring, &first);
        log.refresh_keys();
        assert!(matches!(recorded(&log, "d-2"), Written::Recorded { .. }));
        assert_eq!(journal.markers().len(), 1, "the same keys mark nothing");

        // Other material under the same version label: marked again, other fingerprints.
        let other = coordinator(8, 1);
        hold(&keyring, &other);
        log.refresh_keys();
        assert!(matches!(recorded(&log, "d-3"), Written::Recorded { .. }));
        let markers = journal.markers();
        assert_eq!(markers.len(), 2);
        assert_eq!(markers[1]["commitments"]["key_version"], "v1");
        assert_eq!(fingerprints(&markers[1]), of(&other));
        assert_ne!(of(&first).0, of(&other).0);
        assert_ne!(of(&first).1, of(&other).1);

        // A rotation: a new version, a new fingerprint.
        let rotated = coordinator(8, 2);
        hold(&keyring, &rotated);
        log.refresh_keys();
        assert!(matches!(recorded(&log, "d-4"), Written::Recorded { .. }));
        let markers = journal.markers();
        assert_eq!(markers.len(), 3);
        assert_eq!(markers[2]["pseudonyms"]["key_version"], "v2");
        assert_eq!(fingerprints(&markers[2]), of(&rotated));
        assert_ne!(of(&other).1, of(&rotated).1);

        // Each decision follows the marker of its keys, in one run that chains.
        let records = journal.records();
        let kinds: Vec<&str> = records
            .iter()
            .map(|record| record["kind"].as_str().expect("a kind"))
            .collect();
        assert_eq!(
            kinds,
            [
                "marker", "decision", "decision", "marker", "decision", "marker", "decision"
            ]
        );
        assert!(
            records[4]["inputs"]["context"]
                .as_str()
                .is_some_and(|tag| tag.starts_with("hmac-sha256:v1:")),
            "{}",
            records[4]["inputs"]
        );
        assert!(
            records[6]["inputs"]["context"]
                .as_str()
                .is_some_and(|tag| tag.starts_with("hmac-sha256:v2:"))
        );
        permguard_decisions::chain::verify(&records, None).expect("the run verifies");

        // The keys withdrawn: nothing recorded under the ones held before.
        keyring.replace(Vec::new());
        log.refresh_keys();
        assert!(log.keys().is_none());
        assert_eq!(
            recorded(&log, "d-5"),
            Written::Refused(NO_ZONE_KEYS.to_owned())
        );
    }

    /// A version the witness refuses is never in force, and the log says why; the keys a decision
    /// took are those its record and marker are made under, whatever is in force since.
    #[test]
    fn a_refused_key_is_never_used_and_a_decision_keeps_the_keys_it_took() {
        let journal = Arc::new(Journal::default());
        let keyring = Arc::new(ZoneKeyring::default());
        let log = following(&journal, &keyring, "v9");
        let first = coordinator(9, 1);
        hold(&keyring, &first);
        log.refresh_keys();
        let taken = log.keys().expect("in force");

        hold(&keyring, &coordinator(9, 9));
        log.refresh_keys();
        assert!(log.keys().is_none(), "a refused version is not in force");
        assert!(
            log.key_refusal()
                .is_some_and(|refused| refused.contains("`v9`"))
        );
        assert!(
            log.unrecordable()
                .is_some_and(|reason| reason.contains("`v9`"))
        );

        // A decision that took the keys before records under them.
        assert!(matches!(
            log.record(&decided("d-1", Some(taken))).expect("recorded"),
            Written::Recorded { .. }
        ));
        assert_eq!(fingerprints(&journal.markers()[0]), of(&first));

        // A key accepted again ends the refusal.
        hold(&keyring, &coordinator(9, 2));
        log.refresh_keys();
        assert!(log.key_refusal().is_none());
        assert!(log.keys().is_some());
    }
}
