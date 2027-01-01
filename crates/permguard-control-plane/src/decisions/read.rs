// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Serving a page of records, and the proof that goes with it.
//!
//! # One copy, read where it was received
//!
//! The records are the runs the Host's consumer received of each ledger, under
//! `streams/<type>/<version>/consumer/tenants/<tenant>/`, the only copy of their bytes
//! (`req1-iam-community.md`, Tenants on the volume): a read names positions in those runs, a run
//! and a sequence in it, and copies nothing. Every scope names its tenant, `platform` when the
//! call names none, and reads that tenant's runs alone (Tenants on the volume, At rest, by
//! directory): a tenant scope every run of its ledger, by producer and opening order; a stream
//! scope the one run it names.
//!
//! # Falling off retention is answered, not discovered
//!
//! An offset older than what the scope still holds is refused explicitly, with
//! the oldest offset now available. A consumer returning from a long outage
//! therefore learns three things at once — that it lost records, where the
//! remaining ones begin, and that its run was not clean — instead of resuming
//! from the wrong place and reporting success.
//!
//! # What a tenant can verify, and how
//!
//! A tenant-scoped reader sees a subsequence of a producer's stream, so the
//! chain does not verify for it: the records in between belong to other
//! tenants and must not be disclosed. The inclusion path is what closes that
//! gap — it proves *this record was in a batch signed by that producer, and
//! has not been altered* without handing over anything of anybody else's.

use std::collections::BTreeMap;

use permguard_core::encoding::hex;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use permguard_core::authz::Resource;
use permguard_core::identifier::{HostId, LedgerId, Tenant, ZoneId, read_hex};
use permguard_decisions::merkle;
use permguard_host::composition::{ConsumedRun, StreamConsumer};
use permguard_stream::cursor::{
    Cursor, CursorError, Position, filter_digest, open_watermark, seal_watermark,
};
use permguard_stream::engine::batch::{SealedBatch, digest_string};

use crate::decisions::cursorkey::CursorKeys;
use permguard_stream::{Block, Coverage, Frontier, Window};

/// Which records a reader is asking for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Scope {
    /// One run the Host's consumer holds of `tenant`'s, by its producer's `host_id` and the run's
    /// id, in hex: the privileged read of one producer's chain.
    Stream {
        /// The tenant whose runs alone are looked in.
        tenant: Tenant,
        /// The producer's `host_id`.
        pdp_id: String,
        /// The run.
        instance: String,
    },
    /// One ledger's records, from every run of it.
    Tenant {
        /// The tenant the zone belongs to.
        tenant: Tenant,
        /// The zone that owns them.
        zone: String,
        /// The ledger they were decided from.
        ledger: String,
    },
}

impl Scope {
    /// A stable name for this scope, which an offset is bound to.
    pub fn key(&self) -> String {
        match self {
            Self::Stream {
                tenant,
                pdp_id,
                instance,
            } => format!("stream:{tenant}:{pdp_id}:{instance}"),
            Self::Tenant {
                tenant,
                zone,
                ledger,
            } => format!("tenant:{tenant}:{zone}:{ledger}"),
        }
    }

    /// The tenant the scope names, whose data alone it reads.
    pub fn tenant(&self) -> Tenant {
        match self {
            Self::Stream { tenant, .. } | Self::Tenant { tenant, .. } => *tenant,
        }
    }
}

/// The API family a decision-log offset belongs to.
///
/// Inside every offset's signature, so a position in the decision log presented against the event
/// log is a stable refusal rather than a read of the wrong evidence.
pub const API: &str = permguard_core::domains::interface::DECISIONS_NATIVE_V1;

/// Where a carried record names the place it was first written (BUG-0398).
const CARRIED_FROM: &[&str] = &["stream", "carried_from"];

/// The decision log declares no filters, and says so explicitly.
///
/// An empty *declared* filter set rather than no filter binding at all: the binding is what a
/// later filter would be added to, and a cursor issued today keeps meaning the same read when one
/// is. The digest of `{}` is a constant, computed once.
pub fn filters() -> String {
    filter_digest(&serde_json::json!({}))
}

/// One page of records, and where to continue.
///
/// The shared stream block, with decision records in it. What used to be a type of this module is
/// now [`permguard_stream::Block`]: the decision log and the event log answer the same shape,
/// because a consumer reading one should not have to learn a second contract to read the other.
pub type Page = Block<Value>;

/// One record's place in the tree its batch was signed with.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Inclusion {
    /// Which record this proves.
    pub seq: u64,
    /// The digest of the record, which is the leaf.
    pub leaf: String,
    /// The root the path reaches — the one the signed envelope attests.
    pub root: String,
    /// The siblings, from the leaf upwards.
    pub path: Vec<permguard_decisions::merkle::Step>,
}

/// Why a read was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReadError {
    /// The offset is not usable here.
    Offset(CursorError),
    /// The offset is older than what is held; here is where to resume, and how much was lost.
    ///
    /// Expected retention behaviour, not corruption. The consumer learns three things at once —
    /// that it lost records, where the remaining ones begin, and how many positions are gone —
    /// instead of resuming from the wrong place and reporting success.
    Expired {
        /// The oldest offset the scope still holds.
        oldest: String,
        /// The first position still held.
        oldest_sequence: u64,
        /// Where the consumer stood.
        requested_sequence: u64,
    },
    /// The store could not answer.
    Unavailable(String),
    /// A tenant scope no ledger answers to: `not_found`, never an empty complete page (WP-6.3a).
    Unknown(String),
    /// A run the Host's consumer does not hold: `not_found`, never an empty complete page (WP-6.3c,
    /// after the review).
    NotHeld(String),
}

impl std::fmt::Display for ReadError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Offset(error) => write!(formatter, "{error}"),
            Self::Expired {
                oldest,
                oldest_sequence,
                requested_sequence,
            } => write!(
                formatter,
                "this offset stands at {requested_sequence} and the oldest still held is \
                 {oldest_sequence}: the records in between left on the retention schedule. Resume \
                 from `{oldest}`, knowing that {} positions are gone",
                oldest_sequence.saturating_sub(*requested_sequence)
            ),
            Self::Unavailable(detail) | Self::Unknown(detail) | Self::NotHeld(detail) => {
                write!(formatter, "{detail}")
            }
        }
    }
}

/// The code a read refused with this error answers (WP-5.5): a cursor's own, `offset_invalid`
/// otherwise as before.
pub fn refusal_code(error: &ReadError) -> &'static str {
    match error {
        ReadError::Offset(error) => error.code(),
        _ => permguard_core::codes::stream::OFFSET_INVALID,
    }
}

/// The class and code a refused read answers: a store or consumer that could not answer is
/// `unavailable`, never taken for a bad offset (WP-6.1b, after the review); anything else is the
/// offset's own refusal.
pub fn refusal(error: &ReadError) -> (permguard_core::ErrorClass, &'static str) {
    match error {
        ReadError::Unavailable(_) => (
            permguard_core::ErrorClass::Unavailable,
            permguard_core::codes::stream::STORE_UNAVAILABLE,
        ),
        ReadError::Unknown(_) => (
            permguard_core::ErrorClass::NotFound,
            permguard_core::codes::stream::SCOPE_UNKNOWN,
        ),
        ReadError::NotHeld(_) => (
            permguard_core::ErrorClass::NotFound,
            permguard_core::codes::stream::STREAM_UNKNOWN,
        ),
        _ => (permguard_core::ErrorClass::Validation, refusal_code(error)),
    }
}

/// Where a read finds its records: the Host's consumer of the decision stream, when one is
/// composed (WP-6.1b), and the catalog its tenant scopes are resolved through, in the scope's
/// tenant alone.
#[derive(Clone, Copy)]
pub struct Sources<'a> {
    pub host: Option<&'a StreamConsumer>,
    /// What turns a tenant route's names into the ids the consumer's runs are filed by.
    pub catalog: Option<&'a std::sync::Arc<dyn crate::catalog::Catalog>>,
}

/// One run of the Host's consumer a read covers, and the name its position is kept under.
pub struct HostRun {
    pub resource: Resource,
    pub run: ConsumedRun,
    pub key: String,
}

/// How many originals a read takes at a time: copies were carried in the order of their originals.
const ORIGINALS: usize = 64;

/// The records the copies of one read were carried from, as the runs it covers hold them.
pub(crate) struct Originals<'a> {
    consumer: &'a StreamConsumer,
    runs: &'a [HostRun],
    /// The last of them read: the run's place in `runs`, and its records by sequence.
    read: Option<(usize, BTreeMap<u64, Vec<u8>>)>,
}

impl<'a> Originals<'a> {
    pub(crate) fn new(consumer: &'a StreamConsumer, runs: &'a [HostRun]) -> Self {
        Self {
            consumer,
            runs,
            read: None,
        }
    }

    /// Whether `record`, read from a run of `producer`, is a copy carried into it from a run this
    /// read covers too, which holds that very record at the sequence the copy names under the
    /// members `path` (BUG-0398): the reader holds the original, so it reads that one alone. A
    /// coordinator, which never received the original, reads the copy; a read of one run holds no
    /// other run, so it returns every record of it.
    ///
    /// A fork gives one run two contents: where the run held took the other branch, what stands at
    /// that sequence is another record, and the copy is the only one of its own.
    pub(crate) fn hold(
        &mut self,
        record: &Value,
        path: &[&str],
        producer: &HostId,
    ) -> Result<bool, String> {
        let Some((run, seq)) = carried_from(record, path) else {
            return Ok(false);
        };
        let Some(at) = self.runs.iter().position(|held| {
            held.run.producer == *producer
                && held.run.run == run
                && held.run.oldest_retained.max(1) <= seq
                && seq <= held.run.acked
        }) else {
            return Ok(false);
        };
        let original = match self.at(at, seq)? {
            Some(bytes) => serde_json::from_slice::<Value>(bytes)
                .map_err(|error| format!("a record of the Host's stream: {error}"))?,
            // Deleted since the runs were listed: the copy is what is left of it.
            None => return Ok(false),
        };
        Ok(without_place(original, path) == without_place(record.clone(), path))
    }

    /// The record at `seq` of the run at `at`, read with those after it.
    fn at(&mut self, at: usize, seq: u64) -> Result<Option<&Vec<u8>>, String> {
        let held = self
            .read
            .as_ref()
            .is_some_and(|(run, records)| *run == at && records.contains_key(&seq));
        if !held {
            let HostRun { resource, run, .. } = &self.runs[at];
            let page = self
                .consumer
                .records(resource, &run.producer, &run.run, seq, ORIGINALS)?;
            self.read = Some((at, page.records.into_iter().collect()));
        }
        Ok(self
            .read
            .as_ref()
            .and_then(|(_, records)| records.get(&seq)))
    }
}

/// The place `record` names under the members `path` as the one it was carried from.
fn carried_from(record: &Value, path: &[&str]) -> Option<([u8; 16], u64)> {
    let from = path
        .iter()
        .try_fold(record, |value, member| value.get(member))?;
    Some((
        from.get("instance")
            .and_then(Value::as_str)
            .and_then(read_hex)?,
        from.get("seq").and_then(Value::as_u64)?,
    ))
}

/// `record` without what carrying it changes: its run and the place it was carried from, the
/// member at `path` and its `instance` neighbour, its sequence and its predecessor.
fn without_place(mut record: Value, path: &[&str]) -> Value {
    let Some((carried, stream)) = path.split_last() else {
        return record;
    };
    if let Some(stream) = stream
        .iter()
        .try_fold(&mut record, |value, member| value.get_mut(member))
        .and_then(Value::as_object_mut)
    {
        stream.remove("instance");
        stream.remove(*carried);
    }
    if let Some(record) = record.as_object_mut() {
        record.remove("seq");
        record.remove("prev");
    }
    record
}

/// The cursor stream a consumer run's position is kept under.
pub(crate) fn host_key(run: &ConsumedRun) -> String {
    format!("host:{}:{}", run.producer.hex(), hex(&run.run))
}

/// The resource the records of the ledger `zone`/`ledger` of `tenant` are filed under: the Data
/// Plane's ledger (`req1-iam-community.md`, Tenants on the volume, By resource). By the text a
/// scope holds: with no catalog composed, a name stays one.
pub(crate) fn ledger_resource(tenant: Tenant, zone: &str, ledger: &str) -> Resource {
    Resource::Ledger {
        plane: "data".to_owned(),
        tenant,
        zone_id: zone.to_owned(),
        ledger_id: ledger.to_owned(),
    }
}

/// The consumer runs `scope` covers, of its tenant alone: a stream scope the one run it names,
/// when the consumer holds it; a tenant scope, already by concrete ids, every run of its ledger
/// by producer and opening order (owner decision of 2026-10-18), read from its tenant's directory
/// alone.
fn runs_of(sources: &Sources<'_>, scope: &Scope) -> Result<Vec<HostRun>, ReadError> {
    let unavailable = |error: String| ReadError::Unavailable(error);
    let Some(host) = sources.host else {
        return Ok(Vec::new());
    };
    let (resource, only) = match scope {
        Scope::Stream {
            tenant,
            pdp_id,
            instance,
        } => {
            let (Some(producer), Some(run)) = (producer_of(pdp_id), read_hex(instance)) else {
                return Ok(Vec::new());
            };
            let Some(resource) = host.locate(*tenant, &producer, &run).map_err(unavailable)? else {
                return Ok(Vec::new());
            };
            (resource, Some((producer, run)))
        }
        Scope::Tenant {
            tenant,
            zone,
            ledger,
        } => (ledger_resource(*tenant, zone, ledger), None),
    };
    Ok(host
        .runs(&resource)
        .map_err(unavailable)?
        .into_iter()
        .filter(|held| {
            only.is_none_or(|(producer, run)| held.producer == producer && held.run == run)
        })
        .map(|held| HostRun {
            key: host_key(&held),
            resource: resource.clone(),
            run: held,
        })
        .collect())
}

/// The tenant scope by the ledger's concrete ids (WP-6.3a, owner decision of 2026-10-20), what a
/// read is keyed and bound by: names resolved through the catalog, in the scope's tenant alone;
/// ids taken as they are when the catalog holds the ledger in that tenant or the consumer holds
/// runs of it there, so a deleted ledger's evidence stays readable by its ids; anything else, a
/// zone of another tenant included, `not_found`. A stream scope, and any scope with no catalog
/// composed, is returned as it is.
pub fn canonical(sources: &Sources<'_>, scope: Scope) -> Result<Scope, ReadError> {
    use crate::catalog::CatalogError;
    use permguard_core::catalog::Selector;

    let Scope::Tenant {
        tenant,
        zone,
        ledger,
    } = scope
    else {
        return Ok(scope);
    };
    let Some(catalog) = sources.catalog else {
        return Ok(Scope::Tenant {
            tenant,
            zone,
            ledger,
        });
    };
    let unknown = || {
        ReadError::Unknown(format!(
            "`{zone}/{ledger}` is not a ledger this store holds in the tenant `{tenant}`: a name \
             the catalog does not hold there, or ids neither the catalog nor the Host's stream \
             holds there"
        ))
    };
    let found = catalog
        .get_zone(tenant, &Selector::parse(&zone))
        .and_then(|found| {
            let held =
                catalog.get_ledger(tenant, &Selector::Id(found.id), &Selector::parse(&ledger))?;
            Ok((found.id, held.id))
        });
    match found {
        Ok((zone, ledger)) => Ok(Scope::Tenant {
            tenant,
            zone: zone.to_string(),
            ledger: ledger.to_string(),
        }),
        Err(CatalogError::NotFound { .. }) => {
            let (Selector::<ZoneId>::Id(zone_id), Selector::<LedgerId>::Id(ledger_id)) =
                (Selector::parse(&zone), Selector::parse(&ledger))
            else {
                return Err(unknown());
            };
            let scope = Scope::Tenant {
                tenant,
                zone: zone_id.to_string(),
                ledger: ledger_id.to_string(),
            };
            if runs_of(sources, &scope)?.is_empty() {
                Err(unknown())
            } else {
                Ok(scope)
            }
        }
        Err(error) => Err(ReadError::Unavailable(format!(
            "the catalog could not name this ledger: {error}"
        ))),
    }
}

/// The producer a read names, by its `host_id` in hex, either case taken as it always was.
pub(crate) fn producer_of(text: &str) -> Option<HostId> {
    HostId::parse_hex(&text.to_ascii_lowercase())
}

/// Reads one bounded block of `scope` from `sources`: each consumer run, from the position the
/// cursor keeps for it.
///
/// # What changed, and why it had to
///
/// This used to take a record limit and a base64 JSON offset a consumer could edit. Both were
/// wrong in ways that only show up in production: a record limit alone does not bound a response,
/// and an unauthenticated offset is a position a consumer can move itself to — including one
/// issued for another tenant. Both are now the shared contract's, so the decision log and the
/// event log cannot answer them differently.
pub fn read_with(
    sources: &Sources<'_>,
    scope: &Scope,
    keys: &CursorKeys,
    window: &Window,
) -> Result<Page, ReadError> {
    // Keyed and bound by the ledger's concrete ids, never by the names it was asked by (WP-6.3a).
    let scope = &canonical(sources, scope.clone())?;
    let host_runs = runs_of(sources, scope)?;
    // A run nobody holds is not an empty one (WP-6.3c, after the review).
    if let Scope::Stream {
        pdp_id, instance, ..
    } = scope
        && host_runs.is_empty()
    {
        return Err(ReadError::NotHeld(format!(
            "the Host's stream holds no run `{pdp_id}/{instance}`"
        )));
    }
    let stream = scope.key();
    // The resource's own key (WP-3.3): an offset of one resource never opens under another's.
    let key = &keys
        .for_resource(&stream)
        .map_err(|error| ReadError::Unavailable(error.to_string()))?;
    let filters = filters();
    // The export's bound, when this read is one: a watermark this server sealed for exactly this
    // read, or refused like a `from` of another (BUG-0490).
    let until = window
        .until
        .as_deref()
        .map(|token| open_watermark(token, key, API, &stream, &filters))
        .transpose()
        .map_err(ReadError::Offset)?;

    let oldest_available = Cursor::beginning(API, &stream, &filters, until.clone())
        .seal_v2(key, keys.now(), keys.lifetime())
        .map_err(ReadError::Offset)?;

    let mut cursor = match &window.from {
        Some(token) => Cursor::open_any(token, key, API, &stream, &filters, keys.now())
            .map_err(ReadError::Offset)?,
        None => Cursor::beginning(API, &stream, &filters, until.clone()),
    };
    // The export bound travels *inside* the offset, so a caller cannot drop it on a later page and
    // turn a finite export into an endless one.
    //
    // It is *adopted* rather than required, because an export cannot state its bound on its first
    // page: the bound is that page's own watermark, which the caller does not have until it has
    // been answered. So a cursor carrying no bound may take one — that is the second page of an
    // export declaring what it is — and a cursor already carrying one must be presented with the
    // same one. Changing it afterwards, or dropping it, is a different read.
    match (&cursor.until, &until) {
        (Some(held), Some(asked)) if held != asked => {
            return Err(ReadError::Offset(CursorError::WrongFilters));
        }
        (Some(_), None) => return Err(ReadError::Offset(CursorError::WrongFilters)),
        _ => cursor.until.clone_from(&until),
    }

    let limit = window.records();
    let byte_budget = window.bytes();
    let mut records: Vec<Value> = Vec::new();
    // The consumer run each record was read of.
    let mut origins: Vec<usize> = Vec::new();
    let mut bytes = 0u64;
    let mut examined = 0usize;
    let mut bound_by_bytes = false;
    let mut end = Frontier::empty();

    for (index, held) in host_runs.iter().enumerate() {
        let run = &held.run;
        end.cover(&held.key, run.acked + 1);
        let at = cursor.position(&held.key).segment;
        // A run whose prefix left on the retention schedule while this reader stood in it.
        if at != 0 && at < run.oldest_retained {
            return Err(ReadError::Expired {
                oldest: oldest_available,
                oldest_sequence: run.oldest_retained,
                requested_sequence: at,
            });
        }
        let from = at.max(run.oldest_retained).max(1);
        // Nothing readable left in the run (read to its end, or its whole prefix pruned): the
        // reader has observed all of it, so `more` does not stay true for it (after the review).
        if from > run.acked {
            cursor.frontier.cover(&held.key, run.acked + 1);
            continue;
        }
        if records.len() >= limit || bound_by_bytes {
            continue;
        }
        let host = sources
            .host
            .ok_or_else(|| ReadError::Unavailable("no consumer is composed".to_owned()))?;
        let page = host
            .records(
                &held.resource,
                &run.producer,
                &run.run,
                from,
                limit - records.len(),
            )
            .map_err(ReadError::Unavailable)?;
        let mut originals = Originals::new(host, &host_runs);
        let mut next = from;
        for (seq, record) in page.records {
            // No further than what the run acknowledged, whatever its reads answer (WP-6.3a).
            if seq > run.acked {
                break;
            }
            let value: Value = serde_json::from_slice(&record).map_err(|error| {
                ReadError::Unavailable(format!("a record of the Host's stream: {error}"))
            })?;
            // A copy of a record this view reads where it was first written (BUG-0398).
            if originals
                .hold(&value, CARRIED_FROM, &run.producer)
                .map_err(ReadError::Unavailable)?
            {
                next = seq + 1;
                continue;
            }
            let size = record.len() as u64;
            if !records.is_empty() && bytes + size > byte_budget {
                bound_by_bytes = true;
                break;
            }
            bytes += size;
            examined += 1;
            records.push(value);
            origins.push(index);
            next = seq + 1;
        }
        cursor.advance(
            &held.key,
            Position {
                segment: next,
                offset: 0,
            },
        );
        if next > from {
            cursor.frontier.cover(&held.key, next);
        }
    }

    let observed_frontier = cursor.frontier.clone();
    let more = permguard_stream::more(until.as_ref(), &observed_frontier, &end);

    let (proof, inclusion) = if window.proof {
        host_proof(
            sources.host,
            &host_runs,
            &records,
            &origins,
            permguard_core::domains::digest::DECISION_RECORD,
        )?
    } else {
        (Vec::new(), Vec::new())
    };

    Ok(Page {
        records,
        next: cursor
            .seal_v2(key, keys.now(), keys.lifetime())
            .map_err(ReadError::Offset)?,
        oldest_available,
        // The snapshot a bounded read is of: the one it was given, or every producer's end at
        // this page, never the frontier this page reached, which a later page has always passed
        // (BUG-0029, BUG-0151). The events read answers the same.
        high_watermark: seal_watermark(until.as_ref().unwrap_or(&end), key, API, &stream, &filters)
            .map_err(ReadError::Offset)?,
        more,
        proof,
        inclusion,
        coverage: Coverage {
            // A run is contiguous and its chain verifies across the block. A tenant view is a
            // subsequence — the records in between belong to other tenants and are not
            // disclosed — so the chain does not, and the inclusion paths are what there is.
            contiguous: matches!(scope, Scope::Stream { .. }),
            examined,
            // Nothing filters here yet, so the scan bound is never what stopped a block. The field
            // is reported rather than omitted because the contract is shared, and a consumer that
            // reads both stores reads one shape.
            scan_bounded: false,
        },
    })
}

/// The format of a `proof[]` entry the Host's engine sealed: its batch's JWS.
pub const HOST_FORMAT: &str = "host-batch-v1";

/// The sealed batch of every consumer run's records in the page, each once, and each record's
/// RFC 6962 path to the root its batch's envelope signs, its leaves digested under `domain`: what
/// the decision and the event reads both prove a Host record with (WP-6.2b). Each run's batches
/// are read once for the page, so a page costs what it holds, not what its runs held before it
/// (BUG-0413).
pub fn host_proof(
    host: Option<&StreamConsumer>,
    runs: &[HostRun],
    records: &[Value],
    origins: &[usize],
    domain: &str,
) -> Result<(Vec<Value>, Vec<Value>), ReadError> {
    // The sequence of each record a run proves, by run.
    let mut seqs: Vec<(usize, u64)> = Vec::new();
    for (record, index) in records.iter().zip(origins) {
        let seq = record
            .get("seq")
            .and_then(Value::as_u64)
            .ok_or_else(|| ReadError::Unavailable("a record names no sequence".to_owned()))?;
        seqs.push((*index, seq));
    }
    // Each run's batches covering them, read and decoded once.
    let mut held: Vec<(usize, Vec<HostBatch>)> = Vec::new();
    for &(index, _) in &seqs {
        if held.iter().any(|(run, _)| *run == index) {
            continue;
        }
        let host =
            host.ok_or_else(|| ReadError::Unavailable("no consumer is composed".to_owned()))?;
        let run = &runs[index];
        let wanted: Vec<u64> = seqs
            .iter()
            .filter(|(at, _)| *at == index)
            .map(|(_, seq)| *seq)
            .collect();
        let decoded = host
            .batches(&run.resource, &run.run.producer, &run.run.run, &wanted)
            .map_err(ReadError::Unavailable)?
            .iter()
            .map(|bytes| HostBatch::decode(bytes, domain))
            .collect::<Result<Vec<_>, _>>()?;
        held.push((index, decoded));
    }
    let mut proof = Vec::new();
    let mut inclusion = Vec::new();
    // `(run index, position in its run's batches)` of each batch already in the proof.
    let mut proved: Vec<(usize, usize)> = Vec::new();
    for (index, seq) in seqs {
        let batches = held
            .iter()
            .find(|(run, _)| *run == index)
            .map(|(_, batches)| batches.as_slice())
            .unwrap_or_default();
        let at = batches
            .iter()
            .position(|batch| (batch.first..=batch.last).contains(&seq))
            .ok_or_else(|| {
                ReadError::Unavailable(format!(
                    "no batch covers sequence {seq} of run {}: a proof missing part of itself \
                     must not be returned as one",
                    hex(&runs[index].run.run)
                ))
            })?;
        let batch = &batches[at];
        if !proved.contains(&(index, at)) {
            proved.push((index, at));
            proof.push(serde_json::json!({
                "format": HOST_FORMAT,
                "signature": batch.signature,
            }));
        }
        let position = (seq - batch.first) as usize;
        let path = merkle::path(&batch.leaves, position).ok_or_else(|| {
            ReadError::Unavailable(format!("no inclusion path for sequence {seq}"))
        })?;
        inclusion.push(
            serde_json::to_value(Inclusion {
                seq,
                leaf: batch.leaves[position].clone(),
                root: batch.root.clone(),
                path,
            })
            .map_err(|error| ReadError::Unavailable(error.to_string()))?,
        );
    }
    Ok((proof, inclusion))
}

/// A sealed batch as a proof uses it: the span it covers, its signature, and its records'
/// leaves under the read's domain with the root they make.
struct HostBatch {
    first: u64,
    last: u64,
    signature: Value,
    leaves: Vec<String>,
    root: String,
}

impl HostBatch {
    fn decode(bytes: &[u8], domain: &str) -> Result<Self, ReadError> {
        use base64::Engine as _;
        let sealed = SealedBatch::decode(bytes)
            .map_err(|error| ReadError::Unavailable(error.to_string()))?;
        let envelope = sealed
            .envelope_unverified()
            .map_err(|error| ReadError::Unavailable(error.to_string()))?;
        let mut leaves = Vec::with_capacity(sealed.records.len());
        for encoded in &sealed.records {
            let record = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(encoded)
                .map_err(|error| ReadError::Unavailable(error.to_string()))?;
            leaves.push(digest_string(domain, &record));
        }
        Ok(Self {
            first: envelope.first_seq,
            last: envelope.last_seq,
            signature: serde_json::to_value(sealed.signature)
                .map_err(|error| ReadError::Unavailable(error.to_string()))?,
            leaves,
            root: envelope.merkle_root,
        })
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod host_reads {
    //! WP-6.1b: the public reads over the Host's consumer.

    use std::sync::{Arc, Mutex};

    use crate::catalog::Catalog;
    use crate::catalog::files::FileCatalog;
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
    use permguard_core::catalog::Selector;
    use permguard_decisions::record;
    use permguard_host::composition::{ConsumedPage, StreamConsumerReads};
    use permguard_stream::engine::batch::{Envelope, Jws, KeyView};
    use serde_json::json;

    use super::*;

    const ROOT: &[u8] = b"a-test-cursor-key-of-32-bytes!!!!";

    fn scratch(tag: &str) -> std::path::PathBuf {
        let root = std::env::temp_dir().join(format!(
            "permguard-decision-host-reads-{tag}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("a directory");
        root
    }

    /// One consumer run the fake holds: its records, batched two at a time.
    struct Run {
        resource: Resource,
        run: ConsumedRun,
        records: Vec<Vec<u8>>,
    }

    /// The Host's consumer, as a Plane reads it.
    struct Held {
        runs: Mutex<Vec<Run>>,
        /// Whether its reads answer records past a run's acknowledgement too.
        past_acked: std::sync::atomic::AtomicBool,
        /// The lookups asked of it: of one batch, and of a page's batches.
        batch_lookups: std::sync::atomic::AtomicUsize,
        batches_lookups: std::sync::atomic::AtomicUsize,
    }

    impl Held {
        fn batch_of(run: &Run, seq: u64) -> Option<Vec<u8>> {
            let first = (seq - 1) / 2 * 2 + 1;
            let last = (first + 1).min(run.records.len() as u64);
            if seq > last {
                return None;
            }
            let records: Vec<&Vec<u8>> = (first..=last)
                .map(|at| &run.records[(at - 1) as usize])
                .collect();
            let leaves: Vec<String> = records
                .iter()
                .map(|record| {
                    digest_string(permguard_core::domains::digest::DECISION_RECORD, record)
                })
                .collect();
            let envelope = Envelope {
                descriptor_version: 1,
                stream_key: KeyView {
                    plane: "data".to_owned(),
                    stream_type: "decisions".to_owned(),
                    resource: run.resource.to_string(),
                    producer_host_id: run.run.producer,
                },
                run: hex(&run.run.run),
                membership_id: None,
                epoch: None,
                first_seq: first,
                last_seq: last,
                count: last - first + 1,
                previous_head: "sha256:00".to_owned(),
                head: leaves.last().cloned().unwrap_or_default(),
                merkle_root: merkle::root(&leaves).expect("a root"),
                batch_id: format!("{}-{first}", hex(&run.run.run)),
                created_at: "2026-10-18T10:00:00Z".to_owned(),
                key_set_epoch: 1,
            };
            SealedBatch {
                signature: Jws {
                    protected: "e30".to_owned(),
                    payload: B64.encode(envelope.signed_bytes().expect("signed bytes")),
                    signature: "c2ln".to_owned(),
                },
                records: records.iter().map(|record| B64.encode(record)).collect(),
            }
            .encode()
            .ok()
        }
    }

    impl StreamConsumerReads for Held {
        fn runs(&self, resource: &Resource) -> Result<Vec<ConsumedRun>, String> {
            Ok(self
                .runs
                .lock()
                .unwrap()
                .iter()
                .filter(|held| &held.resource == resource)
                .map(|held| held.run.clone())
                .collect())
        }

        fn locate(
            &self,
            tenant: permguard_core::identifier::Tenant,
            producer: &HostId,
            run: &[u8; 16],
        ) -> Result<Option<Resource>, String> {
            Ok(self
                .runs
                .lock()
                .unwrap()
                .iter()
                .find(|held| {
                    held.resource.tenant() == Some(tenant)
                        && held.run.producer == *producer
                        && held.run.run == *run
                })
                .map(|held| held.resource.clone()))
        }

        fn records(
            &self,
            _: &Resource,
            producer: &HostId,
            run: &[u8; 16],
            from: u64,
            limit: usize,
        ) -> Result<ConsumedPage, String> {
            let runs = self.runs.lock().unwrap();
            let held = runs
                .iter()
                .find(|held| held.run.producer == *producer && held.run.run == *run)
                .ok_or("no such run")?;
            let from = from.max(held.run.oldest_retained);
            let last = if self.past_acked.load(std::sync::atomic::Ordering::SeqCst) {
                held.records.len() as u64
            } else {
                held.run.acked
            };
            // Past its acknowledgement it answers everything it holds, the limit too ignored.
            let take = if last > held.run.acked {
                usize::MAX
            } else {
                limit
            };
            Ok(ConsumedPage {
                records: (from..=last)
                    .take(take)
                    .map(|seq| (seq, held.records[(seq - 1) as usize].clone()))
                    .collect(),
                low_watermark: None,
            })
        }

        fn batch(
            &self,
            _: &Resource,
            producer: &HostId,
            run: &[u8; 16],
            seq: u64,
        ) -> Result<Option<Vec<u8>>, String> {
            self.batch_lookups
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let runs = self.runs.lock().unwrap();
            Ok(runs
                .iter()
                .find(|held| held.run.producer == *producer && held.run.run == *run)
                .and_then(|held| Self::batch_of(held, seq)))
        }

        fn batches(
            &self,
            _: &Resource,
            producer: &HostId,
            run: &[u8; 16],
            seqs: &[u64],
        ) -> Result<Vec<Vec<u8>>, String> {
            self.batches_lookups
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let runs = self.runs.lock().unwrap();
            let Some(held) = runs
                .iter()
                .find(|held| held.run.producer == *producer && held.run.run == *run)
            else {
                return Ok(Vec::new());
            };
            let mut found: Vec<Vec<u8>> = Vec::new();
            for seq in seqs {
                if let Some(bytes) = Self::batch_of(held, *seq)
                    && found.last() != Some(&bytes)
                {
                    found.push(bytes);
                }
            }
            Ok(found)
        }
    }

    /// A Host record of `producer`'s run `run` at `seq`, for the tenant `acme/governance`, in
    /// its canonical encoding as the engine keeps it.
    fn host_record(producer: u8, run: u8, seq: u64) -> Vec<u8> {
        permguard_stream::jcs::canonicalize(&json!({
            "v": 1,
            "kind": "decision",
            "seq": seq,
            "stream": {"id": hex(&[producer; 16]), "instance": hex(&[run; 16])},
            "store": {"zone": "acme", "ledger": "governance"},
        }))
        .expect("canonical JSON")
    }

    fn run(resource: &Resource, producer: u8, run: u8, count: u64) -> Run {
        Run {
            resource: resource.clone(),
            run: ConsumedRun {
                producer: HostId::from_bytes([producer; 16]),
                run: [run; 16],
                acked: count,
                oldest_retained: 1,
            },
            records: (1..=count)
                .map(|seq| host_record(producer, run, seq))
                .collect(),
        }
    }

    struct Fixture {
        catalog: Arc<dyn Catalog>,
        consumer: StreamConsumer,
        held: Arc<Held>,
        keys: CursorKeys,
        resource: Resource,
    }

    impl Fixture {
        /// Two producers holding runs of the ledger `acme/governance`.
        fn new(tag: &str) -> Self {
            let root = scratch(tag);
            let catalog = FileCatalog::new(root.join("catalog"));
            let zone = catalog
                .create_zone("acme", permguard_core::identifier::Tenant::Platform)
                .expect("a zone");
            let ledger = catalog
                .create_ledger(
                    permguard_core::identifier::Tenant::Platform,
                    &Selector::Id(zone.id),
                    "governance",
                )
                .expect("a ledger");
            let resource = Resource::ledger(
                "data",
                permguard_core::identifier::Tenant::Platform,
                zone.id,
                ledger.id,
            );
            let held = Arc::new(Held {
                runs: Mutex::new(vec![
                    run(&resource, 0xa1, 0x01, 3),
                    run(&resource, 0xb2, 0x02, 2),
                    // Another ledger's run, which no read of this one sees.
                    run(
                        &Resource::ledger(
                            "data",
                            permguard_core::identifier::Tenant::Platform,
                            permguard_core::identifier::ZoneId::from_bytes([0x0a; 16]),
                            permguard_core::identifier::LedgerId::from_bytes([0x0b; 16]),
                        ),
                        0xc3,
                        0x03,
                        4,
                    ),
                ]),
                past_acked: std::sync::atomic::AtomicBool::new(false),
                batch_lookups: std::sync::atomic::AtomicUsize::new(0),
                batches_lookups: std::sync::atomic::AtomicUsize::new(0),
            });
            Self {
                catalog: Arc::new(catalog),
                consumer: StreamConsumer::over(Arc::clone(&held) as Arc<dyn StreamConsumerReads>),
                held,
                keys: CursorKeys::from_root(ROOT, HostId::from_bytes([1; 16]), "decisions")
                    .expect("a cursor key"),
                resource,
            }
        }

        fn read(&self, scope: &Scope, window: &Window) -> Result<Page, ReadError> {
            read_with(
                &Sources {
                    host: Some(&self.consumer),
                    catalog: Some(&self.catalog),
                },
                scope,
                &self.keys,
                window,
            )
        }
    }

    fn tenant() -> Scope {
        Scope::Tenant {
            tenant: permguard_core::identifier::Tenant::Platform,
            zone: "acme".to_owned(),
            ledger: "governance".to_owned(),
        }
    }

    fn named(page: &Page) -> Vec<(String, u64)> {
        page.records
            .iter()
            .map(|record| {
                (
                    record["stream"]["id"]
                        .as_str()
                        .unwrap_or_default()
                        .to_owned(),
                    record["seq"].as_u64().unwrap_or_default(),
                )
            })
            .collect()
    }

    /// WP-6.1b and WP-6.3a, owner decisions of 2026-10-18 and 2026-10-20: the tenant view reads
    /// each producer's runs of the ledger by its concrete ids, from the position the cursor keeps
    /// for each; every record names its `host_id` and run.
    #[test]
    fn the_tenant_view_reads_the_host_runs_by_id() {
        let fixture = Fixture::new("tenant");
        let (a, b) = (hex(&[0xa1; 16]), hex(&[0xb2; 16]));
        let first = fixture
            .read(
                &tenant(),
                &Window {
                    limit_records: 4,
                    ..Window::default()
                },
            )
            .expect("a page");
        assert_eq!(
            named(&first),
            vec![
                (a.clone(), 1),
                (a.clone(), 2),
                (a.clone(), 3),
                (b.clone(), 1)
            ],
        );
        assert!(first.more, "the rest is held");
        assert!(!first.coverage.contiguous);
        let second = fixture
            .read(
                &tenant(),
                &Window {
                    from: Some(first.next.clone()),
                    limit_records: 4,
                    ..Window::default()
                },
            )
            .expect("a page");
        assert_eq!(
            named(&second),
            vec![(b.clone(), 2)],
            "two producers on one ledger, both named"
        );
        assert!(!second.more, "read to the end");
        for record in first.records.iter().chain(&second.records) {
            assert_eq!(
                record["stream"]["instance"].as_str().map(str::len),
                Some(32)
            );
        }
        // Named by its ids, the ledger reads the same, and the cursor opens under either name.
        let page = fixture
            .read(&by_id(&fixture.resource), &Window::default())
            .expect("a page");
        assert_eq!(named(&page).len(), 5);
        fixture
            .read(
                &by_id(&fixture.resource),
                &Window {
                    from: Some(first.next),
                    ..Window::default()
                },
            )
            .expect("bound to the ids, not to the names it was asked by");
    }

    /// BUG-0398: a record carried into another run names where it was first written; the tenant
    /// view reads it there when this consumer holds that place, as the Control Plane of a Host
    /// running both Planes does, and reads the copy where it does not, as a coordinator; a read of
    /// the copy's run alone returns every record of it.
    #[test]
    fn the_tenant_view_reads_a_carried_record_once_where_its_original_is_held() {
        let fixture = Fixture::new("carried");
        let mut copy: Value =
            serde_json::from_slice(&host_record(0xa1, 0x04, 1)).expect("a record");
        copy["stream"]["carried_from"] = json!({"instance": hex(&[0x01; 16]), "seq": 2});
        fixture.held.runs.lock().unwrap().push(Run {
            resource: fixture.resource.clone(),
            run: ConsumedRun {
                producer: HostId::from_bytes([0xa1; 16]),
                run: [0x04; 16],
                acked: 2,
                oldest_retained: 1,
            },
            records: vec![
                permguard_stream::jcs::canonicalize(&copy).expect("canonical JSON"),
                host_record(0xa1, 0x04, 2),
            ],
        });
        let placed = |page: &Page| -> Vec<(String, u64)> {
            page.records
                .iter()
                .map(|record| {
                    (
                        record["stream"]["instance"]
                            .as_str()
                            .unwrap_or_default()
                            .to_owned(),
                        record["seq"].as_u64().unwrap_or_default(),
                    )
                })
                .collect()
        };
        let (original, carried) = (hex(&[0x01; 16]), hex(&[0x04; 16]));
        let copies = |page: &Page| {
            placed(page)
                .into_iter()
                .filter(|(instance, _)| *instance == carried)
                .collect::<Vec<_>>()
        };

        // The original held: the copy is left out, the record after it read.
        let page = fixture.read(&tenant(), &Window::default()).expect("a page");
        assert!(placed(&page).contains(&(original.clone(), 2)));
        assert_eq!(copies(&page), vec![(carried.clone(), 2)]);

        // A read of the copy's run alone returns all of it.
        let stream = Scope::Stream {
            tenant: permguard_core::identifier::Tenant::Platform,
            pdp_id: hex(&[0xa1; 16]),
            instance: carried.clone(),
        };
        let page = fixture.read(&stream, &Window::default()).expect("a page");
        assert_eq!(
            placed(&page),
            vec![(carried.clone(), 1), (carried.clone(), 2)]
        );

        // The original's place no longer held, pruned below it: the copy is read.
        fixture
            .held
            .runs
            .lock()
            .unwrap()
            .iter_mut()
            .find(|held| held.run.run == [0x01; 16])
            .expect("held")
            .run
            .oldest_retained = 3;
        let page = fixture.read(&tenant(), &Window::default()).expect("a page");
        assert_eq!(
            copies(&page),
            vec![(carried.clone(), 1), (carried.clone(), 2)]
        );

        // A coordinator, which never received the original run: the copy is read.
        fixture
            .held
            .runs
            .lock()
            .unwrap()
            .retain(|held| held.run.run != [0x01; 16]);
        let page = fixture.read(&tenant(), &Window::default()).expect("a page");
        assert_eq!(copies(&page), vec![(carried.clone(), 1), (carried, 2)]);
    }

    /// A fork gave one run two contents: this consumer holds one branch, and the producer carried
    /// a record of the other, which names the same run and sequence. It is another record, so the
    /// tenant view reads both; a copy of the very record held there is still read once.
    #[test]
    fn a_record_carried_from_the_other_branch_of_a_fork_is_read() {
        let fixture = Fixture::new("forked-carried");
        let copy = |seq: u64, other: bool| {
            let mut copy: Value =
                serde_json::from_slice(&host_record(0xa1, 0x04, seq)).expect("a record");
            // Of an original carried itself before, every member of its place differs.
            copy["prev"] = json!("sha256:00");
            copy["stream"]["carried_from"] = json!({"instance": hex(&[0x01; 16]), "seq": seq});
            if other {
                copy["at"] = json!("2026-10-19T10:00:00Z");
            }
            permguard_stream::jcs::canonicalize(&copy).expect("canonical JSON")
        };
        fixture.held.runs.lock().unwrap().push(Run {
            resource: fixture.resource.clone(),
            run: ConsumedRun {
                producer: HostId::from_bytes([0xa1; 16]),
                run: [0x04; 16],
                acked: 2,
                oldest_retained: 1,
            },
            records: vec![copy(1, false), copy(2, true)],
        });
        let page = fixture.read(&tenant(), &Window::default()).expect("a page");
        let of = |run: u8| -> Vec<u64> {
            page.records
                .iter()
                .filter(|record| record["stream"]["instance"] == hex(&[run; 16]))
                .filter_map(|record| record["seq"].as_u64())
                .collect()
        };
        assert!(of(0x01).starts_with(&[1, 2]));
        assert_eq!(of(0x04), [2]);
    }

    /// BUG-0408: a copy carried before copies named their original carries nothing that proves
    /// it one, its id and body alike: the tenant view reads it beside its original, never
    /// dropping a record on a likeness.
    #[test]
    fn a_carried_record_that_names_no_original_is_read_beside_it() {
        let fixture = Fixture::new("unnamed-copy");
        let mut copy: Value =
            serde_json::from_slice(&host_record(0xa1, 0x01, 2)).expect("a record");
        copy["stream"]["instance"] = json!(hex(&[0x04; 16]));
        copy["seq"] = json!(1);
        fixture.held.runs.lock().unwrap().push(Run {
            resource: fixture.resource.clone(),
            run: ConsumedRun {
                producer: HostId::from_bytes([0xa1; 16]),
                run: [0x04; 16],
                acked: 1,
                oldest_retained: 1,
            },
            records: vec![permguard_stream::jcs::canonicalize(&copy).expect("canonical JSON")],
        });

        let page = fixture.read(&tenant(), &Window::default()).expect("a page");
        let placed: Vec<(String, u64)> = page
            .records
            .iter()
            .map(|record| {
                (
                    record["stream"]["instance"]
                        .as_str()
                        .unwrap_or_default()
                        .to_owned(),
                    record["seq"].as_u64().unwrap_or_default(),
                )
            })
            .collect();
        assert!(placed.contains(&(hex(&[0x01; 16]), 2)), "{placed:?}");
        assert!(placed.contains(&(hex(&[0x04; 16]), 1)), "{placed:?}");
    }

    /// The tenant scope of `resource` by its ids.
    fn by_id(resource: &Resource) -> Scope {
        match resource {
            Resource::Ledger {
                tenant,
                zone_id,
                ledger_id,
                ..
            } => Scope::Tenant {
                tenant: *tenant,
                zone: zone_id.clone(),
                ledger: ledger_id.clone(),
            },
            _ => unreachable!("a ledger"),
        }
    }

    /// WP-6.3a: a tenant scope no ledger answers to is `not_found`, never an empty complete
    /// page; ids the catalog no longer names still read what the consumer holds of them.
    #[test]
    fn a_tenant_view_of_a_ledger_nobody_holds_is_not_found() {
        let fixture = Fixture::new("unknown");
        for scope in [
            Scope::Tenant {
                tenant: permguard_core::identifier::Tenant::Platform,
                zone: "acme".to_owned(),
                ledger: "nowhere".to_owned(),
            },
            Scope::Tenant {
                tenant: permguard_core::identifier::Tenant::Platform,
                zone: "elsewhere".to_owned(),
                ledger: "governance".to_owned(),
            },
            by_id(&Resource::ledger(
                "data",
                permguard_core::identifier::Tenant::Platform,
                ZoneId::parse("00000000-0000-4000-8000-000000000001").expect("a zone's id"),
                LedgerId::parse("00000000-0000-4000-8000-000000000002").expect("a ledger's id"),
            )),
        ] {
            let refused = fixture
                .read(&scope, &Window::default())
                .expect_err("no such ledger");
            assert!(matches!(refused, ReadError::Unknown(_)), "{refused:?}");
            assert_eq!(
                refusal(&refused),
                (
                    permguard_core::ErrorClass::NotFound,
                    permguard_core::codes::stream::SCOPE_UNKNOWN
                )
            );
        }
        // Deleted from the catalog, its evidence stays with its ids.
        let held = by_id(&fixture.resource);
        let Scope::Tenant { zone, ledger, .. } = &held else {
            unreachable!("a tenant")
        };
        fixture
            .catalog
            .delete_ledger(
                permguard_core::identifier::Tenant::Platform,
                &Selector::parse(zone),
                &Selector::parse(ledger),
            )
            .expect("deleted");
        let page = fixture.read(&held, &Window::default()).expect("a page");
        assert_eq!(named(&page).len(), 5);
    }

    /// SEC-023 (Tenants on the volume, By resource): a tenant scope reads the runs filed under the
    /// tenant it names, an Account ID's included, and no run of the same ids filed under another
    /// tenant; the zone named under another tenant is one nothing holds; a zone deleted, its
    /// evidence is read by its ids under its tenant.
    #[test]
    fn sec_023_a_tenant_read_takes_the_runs_of_its_zones_tenant_alone() {
        let fixture = Fixture::new("sec-023");
        let theirs =
            permguard_core::identifier::Tenant::parse("2000000000000009").expect("a tenant");
        let zone = fixture
            .catalog
            .create_zone("theirs", theirs)
            .expect("a zone of an Account ID");
        let ledger = fixture
            .catalog
            .create_ledger(theirs, &Selector::Id(zone.id), "governance")
            .expect("a ledger");
        let filed = Resource::ledger("data", theirs, zone.id, ledger.id);
        {
            let mut runs = fixture.held.runs.lock().unwrap();
            runs.push(run(&filed, 0xd4, 0x05, 2));
            // The same ids under another tenant: never theirs.
            runs.push(run(
                &Resource::ledger(
                    "data",
                    permguard_core::identifier::Tenant::Platform,
                    zone.id,
                    ledger.id,
                ),
                0xe5,
                0x06,
                3,
            ));
        }
        let by_name = Scope::Tenant {
            tenant: theirs,
            zone: "theirs".to_owned(),
            ledger: "governance".to_owned(),
        };
        let page = fixture.read(&by_name, &Window::default()).expect("a page");
        assert_eq!(
            named(&page),
            vec![(hex(&[0xd4; 16]), 1), (hex(&[0xd4; 16]), 2)],
            "the runs of the zone's tenant, and no other's"
        );
        // Named under another tenant, by its name or its ids, the zone is one nothing holds
        // there; the runs filed under that tenant with the same ids are that tenant's alone.
        let elsewhere = Scope::Tenant {
            tenant: permguard_core::identifier::Tenant::Platform,
            zone: "theirs".to_owned(),
            ledger: "governance".to_owned(),
        };
        assert!(matches!(
            fixture.read(&elsewhere, &Window::default()),
            Err(ReadError::Unknown(_))
        ));
        let mirrored = Scope::Tenant {
            tenant: permguard_core::identifier::Tenant::Platform,
            zone: zone.id.clone().to_string(),
            ledger: ledger.id.clone().to_string(),
        };
        assert_eq!(
            named(&fixture.read(&mirrored, &Window::default()).expect("a page")),
            vec![
                (hex(&[0xe5; 16]), 1),
                (hex(&[0xe5; 16]), 2),
                (hex(&[0xe5; 16]), 3)
            ],
            "the same ids under another tenant read that tenant's runs alone"
        );
        fixture
            .catalog
            .delete_ledger(theirs, &Selector::Id(zone.id), &Selector::Id(ledger.id))
            .expect("the ledger is deleted");
        fixture
            .catalog
            .delete_zone(theirs, &Selector::Id(zone.id))
            .expect("the zone is deleted");
        let page = fixture
            .read(&by_id(&filed), &Window::default())
            .expect("a page");
        assert_eq!(
            named(&page),
            vec![(hex(&[0xd4; 16]), 1), (hex(&[0xd4; 16]), 2)],
            "read by its ids under its tenant, once the zone is deleted"
        );
    }

    /// WP-6.3a, F-05: a ledger recreated under the name of a deleted one reads none of the old
    /// one's decisions, and a cursor issued for the old one opens under no other ledger; a
    /// renamed ledger keeps its decisions and its cursors.
    /// WP-7.3 step 4, F-05: a deleted ledger leaves its tombstone, the ledger recreated under
    /// its name is minted a new id, and the old ledger's decisions stay with the old ids, read by
    /// them whole, and never by the new ledger.
    #[test]
    fn f05_a_recreated_ledger_has_a_new_id_and_the_old_ones_evidence_stays_with_it() {
        let fixture = Fixture::new("f05");
        let (zone, ledger) = match &fixture.resource {
            Resource::Ledger {
                zone_id, ledger_id, ..
            } => (zone_id.clone(), ledger_id.clone()),
            _ => unreachable!("a ledger"),
        };
        let before = named(&fixture.read(&tenant(), &Window::default()).expect("a page"));
        assert!(!before.is_empty());

        fixture
            .catalog
            .delete_ledger(
                permguard_core::identifier::Tenant::Platform,
                &Selector::parse(&zone),
                &Selector::parse(&ledger),
            )
            .expect("deleted");
        assert!(
            fixture
                .catalog
                .ledger_tombstone(
                    permguard_core::identifier::Tenant::Platform,
                    ZoneId::parse(&zone).expect("a zone's id"),
                    LedgerId::parse(&ledger).expect("a ledger's id")
                )
                .expect("reads")
                .is_some()
        );
        let recreated = fixture
            .catalog
            .create_ledger(
                permguard_core::identifier::Tenant::Platform,
                &Selector::parse(&zone),
                "governance",
            )
            .expect("recreated under the old name");
        assert_ne!(recreated.id.to_string(), ledger, "an id is never reused");

        let by_ids = Scope::Tenant {
            tenant: permguard_core::identifier::Tenant::Platform,
            zone: zone.clone(),
            ledger: ledger.clone(),
        };
        let kept = fixture
            .read(&by_ids, &Window::default())
            .expect("the old ledger's evidence, by its ids");
        assert_eq!(named(&kept), before);
        let fresh = fixture.read(&tenant(), &Window::default()).expect("a page");
        assert!(fresh.records.is_empty(), "none of it under the new id");
    }

    #[test]
    fn a_ledger_recreated_under_the_same_name_reads_none_of_the_old_ones_decisions() {
        let fixture = Fixture::new("recreated");
        let first = fixture
            .read(
                &tenant(),
                &Window {
                    limit_records: 1,
                    ..Window::default()
                },
            )
            .expect("a page");
        let (zone, _) = match &fixture.resource {
            Resource::Ledger {
                zone_id, ledger_id, ..
            } => (zone_id.clone(), ledger_id.clone()),
            _ => unreachable!("a ledger"),
        };
        fixture
            .catalog
            .rename_ledger(
                permguard_core::identifier::Tenant::Platform,
                &Selector::parse(&zone),
                &Selector::parse("governance"),
                "audit",
            )
            .expect("renamed");
        let renamed = Scope::Tenant {
            tenant: permguard_core::identifier::Tenant::Platform,
            zone: "acme".to_owned(),
            ledger: "audit".to_owned(),
        };
        let page = fixture
            .read(
                &renamed,
                &Window {
                    from: Some(first.next.clone()),
                    ..Window::default()
                },
            )
            .expect("the cursor survives a rename");
        assert_eq!(named(&page).len(), 4);

        fixture
            .catalog
            .create_ledger(
                permguard_core::identifier::Tenant::Platform,
                &Selector::parse(&zone),
                "governance",
            )
            .expect("recreated under the old name");
        let fresh = fixture.read(&tenant(), &Window::default()).expect("a page");
        assert!(
            fresh.records.is_empty(),
            "none of the old ledger's decisions"
        );
        let refused = fixture
            .read(
                &tenant(),
                &Window {
                    from: Some(first.next),
                    ..Window::default()
                },
            )
            .expect_err("a cursor of another ledger");
        assert!(matches!(refused, ReadError::Offset(_)), "{refused:?}");
    }

    /// WP-6.3a: a consumer run is read no further than its acknowledgement, whatever the
    /// consumer's reads answer.
    #[test]
    fn a_host_run_is_read_no_further_than_its_acknowledgement() {
        let fixture = Fixture::new("past-acked");
        {
            let mut runs = fixture.held.runs.lock().unwrap();
            runs[0].run.acked = 1;
        }
        fixture
            .held
            .past_acked
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let page = fixture
            .read(
                &Scope::Stream {
                    tenant: permguard_core::identifier::Tenant::Platform,
                    pdp_id: hex(&[0xa1; 16]),
                    instance: hex(&[0x01; 16]),
                },
                &Window::default(),
            )
            .expect("a page");
        assert_eq!(named(&page), vec![(hex(&[0xa1; 16]), 1)]);
        assert!(!page.more);
        let tenant = fixture.read(&tenant(), &Window::default()).expect("a page");
        assert_eq!(
            named(&tenant),
            vec![
                (hex(&[0xa1; 16]), 1),
                (hex(&[0xb2; 16]), 1),
                (hex(&[0xb2; 16]), 2)
            ]
        );
    }

    /// WP-6.1b: `pdp` and `instance` naming a run the consumer holds read that run alone; any
    /// other pair is a run nobody holds, `not_found`.
    #[test]
    fn a_stream_read_names_a_host_run() {
        let fixture = Fixture::new("stream");
        // Another run of the same producer, which the read does not take.
        let resource = fixture.resource.clone();
        fixture
            .held
            .runs
            .lock()
            .unwrap()
            .push(run(&resource, 0xb2, 0x04, 1));
        let page = fixture
            .read(
                &Scope::Stream {
                    tenant: permguard_core::identifier::Tenant::Platform,
                    pdp_id: hex(&[0xb2; 16]),
                    instance: hex(&[0x02; 16]),
                },
                &Window::default(),
            )
            .expect("a page");
        assert_eq!(
            named(&page),
            vec![(hex(&[0xb2; 16]), 1), (hex(&[0xb2; 16]), 2)]
        );
        assert!(page.coverage.contiguous);
        for (pdp_id, instance) in [
            ("plane-a".to_owned(), "i-1".to_owned()),
            (hex(&[0xb2; 16]), hex(&[0x09; 16])),
        ] {
            let neither = fixture
                .read(
                    &Scope::Stream {
                        tenant: permguard_core::identifier::Tenant::Platform,
                        pdp_id,
                        instance,
                    },
                    &Window::default(),
                )
                .expect_err("no such run");
            assert!(matches!(neither, ReadError::NotHeld(_)), "{neither:?}");
            assert_eq!(
                refusal(&neither),
                (
                    permguard_core::ErrorClass::NotFound,
                    permguard_core::codes::stream::STREAM_UNKNOWN
                )
            );
        }
    }

    /// WP-6.1b, owner decision: a Host record's proof is its sealed batch's JWS, named
    /// `host-batch-v1`, each batch once, and its path reaches the root that batch signs.
    #[test]
    fn a_host_proof_carries_the_sealed_batch_and_its_paths() {
        let fixture = Fixture::new("proof");
        let page = fixture
            .read(
                &Scope::Stream {
                    tenant: permguard_core::identifier::Tenant::Platform,
                    pdp_id: hex(&[0xa1; 16]),
                    instance: hex(&[0x01; 16]),
                },
                &Window {
                    proof: true,
                    ..Window::default()
                },
            )
            .expect("a page");
        assert_eq!(page.records.len(), 3);
        assert_eq!(page.proof.len(), 2, "records 1-2 and 3, each batch once");
        // BUG-0413: the run's batches are asked once for the page, never one by one.
        let asked = |count: &std::sync::atomic::AtomicUsize| {
            count.load(std::sync::atomic::Ordering::SeqCst)
        };
        assert_eq!(
            (
                asked(&fixture.held.batches_lookups),
                asked(&fixture.held.batch_lookups)
            ),
            (1, 0)
        );
        for entry in &page.proof {
            assert_eq!(entry["format"], json!(HOST_FORMAT));
            assert!(entry["signature"]["payload"].is_string());
        }
        assert_eq!(page.inclusion.len(), 3);
        for (record, path) in page.records.iter().zip(&page.inclusion) {
            let path: Inclusion = serde_json::from_value(path.clone()).expect("a path");
            assert_eq!(Some(path.seq), record["seq"].as_u64());
            assert_eq!(
                path.leaf,
                record::digest_of(record).expect("a digest"),
                "the leaf is the record's digest"
            );
            assert_eq!(merkle::recompute(&path.leaf, &path.path), path.root);
        }
        let roots: Vec<String> = page
            .proof
            .iter()
            .map(|entry| {
                let payload = B64
                    .decode(entry["signature"]["payload"].as_str().unwrap_or_default())
                    .expect("base64url");
                serde_json::from_slice::<Envelope>(&payload)
                    .expect("an envelope")
                    .merkle_root
            })
            .collect();
        assert!(
            page.inclusion
                .iter()
                .all(|path| roots.contains(&path["root"].as_str().unwrap_or_default().to_owned())),
            "each path reaches a root a batch in the proof signs"
        );
    }

    /// WP-6.1b, after the review: a run holding nothing readable (its whole prefix pruned) is
    /// observed to its end, so a tail does not answer `more` for it forever.
    #[test]
    fn a_run_with_nothing_left_to_read_is_not_more() {
        let fixture = Fixture::new("pruned-run");
        {
            let mut runs = fixture.held.runs.lock().unwrap();
            let pruned = &mut runs[1];
            pruned.run.oldest_retained = pruned.run.acked + 1;
        }
        let page = fixture.read(&tenant(), &Window::default()).expect("a page");
        assert_eq!(named(&page).len(), 3, "the first producer's");
        assert!(!page.more, "nothing is left to read");
    }

    /// WP-6.1b, after the review: pages bounded by bytes or records resume where they stopped,
    /// across the runs, never skipping or repeating a record.
    #[test]
    fn pages_resume_across_sources_without_a_gap_or_a_repeat() {
        let fixture = Fixture::new("resume");
        let all = named(&fixture.read(&tenant(), &Window::default()).expect("a page"));
        assert_eq!(all.len(), 5);
        for window in [
            Window {
                limit_records: 2,
                ..Window::default()
            },
            Window {
                limit_bytes: 1,
                ..Window::default()
            },
        ] {
            let mut seen = Vec::new();
            let mut from = None;
            for _ in 0..20 {
                let page = fixture
                    .read(
                        &tenant(),
                        &Window {
                            from: from.clone(),
                            ..window.clone()
                        },
                    )
                    .expect("a page");
                seen.extend(named(&page));
                from = Some(page.next.clone());
                if !page.more {
                    break;
                }
            }
            assert_eq!(seen, all, "every record once, in order");
        }
        // A first page the first run fills leaves the second at its start.
        let first = fixture
            .read(
                &tenant(),
                &Window {
                    limit_records: 3,
                    ..Window::default()
                },
            )
            .expect("a page");
        assert!(named(&first).iter().all(|(id, _)| *id == hex(&[0xa1; 16])));
        assert!(first.more);
    }

    /// BUG-0029, BUG-0151: the first page's `high_watermark` is the snapshot's end, every
    /// producer's, not the frontier that page reached: pages read with it as `until` reach every
    /// record present at the first page, across runs, and say `more` until they have.
    #[test]
    fn a_snapshot_bounded_by_the_first_high_watermark_holds_every_record() {
        let fixture = Fixture::new("snapshot");
        let all = named(&fixture.read(&tenant(), &Window::default()).expect("a page"));
        assert_eq!(all.len(), 5);
        let first = fixture
            .read(
                &tenant(),
                &Window {
                    limit_records: 1,
                    ..Window::default()
                },
            )
            .expect("a page");
        let until = first.high_watermark.clone();
        let mut seen = named(&first);
        let (mut from, mut more) = (Some(first.next.clone()), first.more);
        for _ in 0..20 {
            if !more {
                break;
            }
            let page = fixture
                .read(
                    &tenant(),
                    &Window {
                        from: from.clone(),
                        until: Some(until.clone()),
                        limit_records: 1,
                        ..Window::default()
                    },
                )
                .expect("a page");
            assert_eq!(
                page.high_watermark, first.high_watermark,
                "a bounded read keeps the snapshot"
            );
            seen.extend(named(&page));
            from = Some(page.next.clone());
            more = page.more;
        }
        assert_eq!(seen, all, "every record of the snapshot, once, in order");
    }

    /// BUG-0490: an `until` is a watermark this server sealed for exactly this read. Another
    /// scope's, one edited, one written by hand in the unsealed form, or garbage, is refused
    /// `forged`, never read as a bound this scope can never reach.
    #[test]
    fn an_until_not_sealed_for_this_read_is_refused() {
        let fixture = Fixture::new("until");
        let first = fixture
            .read(
                &tenant(),
                &Window {
                    limit_records: 1,
                    ..Window::default()
                },
            )
            .expect("a page");
        let stream = Scope::Stream {
            tenant: permguard_core::identifier::Tenant::Platform,
            pdp_id: hex(&[0xa1; 16]),
            instance: hex(&[0x01; 16]),
        };
        let foreign = fixture
            .read(&stream, &Window::default())
            .expect("a page")
            .high_watermark;
        let (payload, mac) = first
            .high_watermark
            .strip_prefix("w1.")
            .and_then(|rest| rest.split_once('.'))
            .expect("a sealed watermark");
        let mut held: Value =
            serde_json::from_slice(&B64.decode(payload).expect("base64")).expect("JSON");
        let covered = held["frontier"]["covered"]
            .as_object_mut()
            .expect("a frontier");
        let stream_key = covered.keys().next().cloned().expect("a producer");
        covered.insert(stream_key.clone(), json!(1));
        let edited = format!(
            "w1.{}.{mac}",
            B64.encode(serde_json::to_vec(&held).expect("JSON"))
        );
        let unsealed = B64.encode(
            serde_json::to_vec(&json!({"v": 1, "covered": {stream_key: 1}})).expect("JSON"),
        );
        for until in [foreign, edited, unsealed, "garbage".to_owned()] {
            let Err(refused) = fixture.read(
                &tenant(),
                &Window {
                    until: Some(until.clone()),
                    ..Window::default()
                },
            ) else {
                panic!("{until} was read as a bound");
            };
            assert!(
                matches!(refused, ReadError::Offset(CursorError::UntilNotIssued)),
                "{until}: {refused:?}"
            );
        }
        let bounded = fixture
            .read(
                &tenant(),
                &Window {
                    from: Some(first.next.clone()),
                    until: Some(first.high_watermark.clone()),
                    ..Window::default()
                },
            )
            .expect("its own bound");
        assert!(!bounded.more, "its own bound is reached");
    }

    /// WP-6.1b: a cursor standing in a run behind what the consumer still holds is answered,
    /// never silently moved past the records it lost.
    #[test]
    fn a_host_position_behind_retention_is_answered() {
        let fixture = Fixture::new("expired");
        let scope = Scope::Stream {
            tenant: permguard_core::identifier::Tenant::Platform,
            pdp_id: hex(&[0xa1; 16]),
            instance: hex(&[0x01; 16]),
        };
        let first = fixture
            .read(
                &scope,
                &Window {
                    limit_records: 1,
                    ..Window::default()
                },
            )
            .expect("a page");
        assert_eq!(named(&first), vec![(hex(&[0xa1; 16]), 1)]);
        fixture.held.runs.lock().unwrap()[0].run.oldest_retained = 3;
        let refused = fixture
            .read(
                &scope,
                &Window {
                    from: Some(first.next),
                    ..Window::default()
                },
            )
            .expect_err("records 2 left");
        assert!(
            matches!(
                refused,
                ReadError::Expired {
                    oldest_sequence: 3,
                    requested_sequence: 2,
                    ..
                }
            ),
            "{refused:?}"
        );
        // A fresh reader starts at what is held.
        let fresh = fixture.read(&scope, &Window::default()).expect("a page");
        assert_eq!(named(&fresh), vec![(hex(&[0xa1; 16]), 3)]);
    }
}
