// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Serving a page of records, and the proof that goes with it.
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

use anyhow::Result;
use permguard_core::encoding::hex;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use permguard_core::authz::Resource;
use permguard_decisions::{merkle, record};
use permguard_host::composition::{ConsumedRun, StreamConsumer};
use permguard_stream::cursor::{
    Cursor, CursorError, Position, filter_digest, open_watermark, seal_watermark,
};
use permguard_stream::engine::batch::{SealedBatch, digest_string};

use crate::decisions::cursorkey::CursorKeys;
use permguard_stream::{Block, Coverage, Frontier, Window};

use super::store::{DecisionStore, Scope, read_segment};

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
    /// A producer stream neither the legacy store nor the Host's consumer ever held: `not_found`,
    /// never an empty complete page (WP-6.3c, after the review).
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

/// Where a read finds its records: the legacy store, and the Host's consumer of the decision
/// stream when one is composed (WP-6.1b).
#[derive(Clone, Copy)]
pub struct Sources<'a> {
    /// The legacy store; `None` on a backend with no volume, which keeps none (decision X125).
    pub store: Option<&'a DecisionStore>,
    pub host: Option<&'a StreamConsumer>,
    /// What turns a tenant route's names into the ids the consumer's streams are keyed by.
    pub catalog: Option<&'a std::sync::Arc<dyn permguard_core::catalog::Catalog>>,
}

/// One run of the Host's consumer a read covers, and the name its position is kept under.
pub struct HostRun {
    pub resource: Resource,
    pub run: ConsumedRun,
    pub key: String,
}

/// Whether `record`, read from a run of `producer`, is a copy carried into it from a run `runs`
/// still holds at the sequence the copy names under the members `path` (BUG-0398): the reader holds the
/// original, so it reads that one alone. A coordinator, which never received the original, reads
/// the copy; a read of one run holds no other run, so it returns every record of it.
pub(crate) fn carried_copy_held(
    record: &Value,
    path: &[&str],
    producer: &[u8; 16],
    runs: &[HostRun],
) -> bool {
    let Some(from) = path
        .iter()
        .try_fold(record, |value, member| value.get(member))
    else {
        return false;
    };
    let (Some(run), Some(seq)) = (
        from.get("instance")
            .and_then(Value::as_str)
            .and_then(unhex16),
        from.get("seq").and_then(Value::as_u64),
    ) else {
        return false;
    };
    runs.iter().any(|held| {
        held.run.producer == *producer
            && held.run.run == run
            && held.run.oldest_retained.max(1) <= seq
            && seq <= held.run.acked
    })
}

/// The cursor stream a consumer run's position is kept under.
pub(crate) fn host_key(run: &ConsumedRun) -> String {
    format!("host:{}:{}", hex(&run.producer), hex(&run.run))
}

/// Whether `scope` reads the legacy store, and the consumer runs it covers: a stream scope
/// naming a run the consumer holds reads that run alone, any other the legacy store's stream; a
/// tenant scope, already by concrete ids, reads every run of its ledger by producer and opening
/// order (owner decision of 2026-10-18), and never the legacy store, whose tenant views were keyed
/// by names (owner decision of 2026-10-20).
fn sources_of(sources: &Sources<'_>, scope: &Scope) -> Result<(bool, Vec<HostRun>), ReadError> {
    let unavailable = |error: String| ReadError::Unavailable(error);
    let Some(host) = sources.host else {
        return Ok((matches!(scope, Scope::Stream { .. }), Vec::new()));
    };
    match scope {
        Scope::Stream { pdp_id, instance } => {
            let (Some(producer), Some(run)) = (unhex16(pdp_id), unhex16(instance)) else {
                return Ok((true, Vec::new()));
            };
            let Some(resource) = host.locate(&producer, &run).map_err(unavailable)? else {
                return Ok((true, Vec::new()));
            };
            let runs = host
                .runs(&resource)
                .map_err(unavailable)?
                .into_iter()
                .filter(|held| held.producer == producer && held.run == run)
                .map(|held| HostRun {
                    key: host_key(&held),
                    resource: resource.clone(),
                    run: held,
                })
                .collect();
            Ok((false, runs))
        }
        Scope::Tenant { zone, ledger } => {
            let resource = Resource::ledger(
                "data",
                permguard_core::identifier::Tenant::Application,
                zone,
                ledger,
            );
            let runs = host
                .runs(&resource)
                .map_err(unavailable)?
                .into_iter()
                .map(|held| HostRun {
                    key: host_key(&held),
                    resource: resource.clone(),
                    run: held,
                })
                .collect();
            Ok((false, runs))
        }
    }
}

/// The tenant scope by the ledger's concrete ids (WP-6.3a, owner decision of 2026-10-20), what a
/// read is keyed and bound by: names resolved through the catalog; ids taken as they are when the
/// catalog holds the ledger or the consumer holds runs of it, so a deleted ledger's evidence stays
/// readable by its ids; anything else `not_found`. A stream scope, and any scope with no catalog
/// composed, is returned as it is.
pub fn canonical(sources: &Sources<'_>, scope: Scope) -> Result<Scope, ReadError> {
    use permguard_core::catalog::{CatalogError, Selector};

    let Scope::Tenant { zone, ledger } = scope else {
        return Ok(scope);
    };
    let Some(catalog) = sources.catalog else {
        return Ok(Scope::Tenant { zone, ledger });
    };
    let unknown = || {
        ReadError::Unknown(format!(
            "`{zone}/{ledger}` is not a ledger this store holds: a name the catalog does not \
             hold, or ids neither the catalog nor the Host's stream holds"
        ))
    };
    // The route names no tenant: the zone's own, the one whose zones hold it.
    let found = crate::catalog::gate::zone_in_its_tenant(catalog.as_ref(), &Selector::parse(&zone))
        .and_then(|found| {
            let held = catalog.get_ledger(
                found.tenant,
                &Selector::Id(found.id.clone()),
                &Selector::parse(&ledger),
            )?;
            Ok((found.id, held.id))
        });
    match found {
        Ok((zone, ledger)) => Ok(Scope::Tenant { zone, ledger }),
        Err(CatalogError::NotFound { .. }) => {
            let (Selector::Id(zone_id), Selector::Id(ledger_id)) =
                (Selector::parse(&zone), Selector::parse(&ledger))
            else {
                return Err(unknown());
            };
            let held = match sources.host {
                Some(host) => !host
                    .runs(&Resource::ledger(
                        "data",
                        permguard_core::identifier::Tenant::Application,
                        &zone_id,
                        &ledger_id,
                    ))
                    .map_err(ReadError::Unavailable)?
                    .is_empty(),
                None => false,
            };
            if held {
                Ok(Scope::Tenant {
                    zone: zone_id,
                    ledger: ledger_id,
                })
            } else {
                Err(unknown())
            }
        }
        Err(error) => Err(ReadError::Unavailable(format!(
            "the catalog could not name this ledger: {error}"
        ))),
    }
}

pub fn unhex16(text: &str) -> Option<[u8; 16]> {
    if text.len() != 32 {
        return None;
    }
    let mut bytes = [0u8; 16];
    for (at, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(text.get(at * 2..at * 2 + 2)?, 16).ok()?;
    }
    Some(bytes)
}

/// Reads one bounded block of `scope` from the legacy store alone.
pub fn read(
    store: &DecisionStore,
    scope: &Scope,
    keys: &CursorKeys,
    window: &Window,
) -> Result<Page, ReadError> {
    read_with(
        &Sources {
            store: Some(store),
            host: None,
            catalog: None,
        },
        scope,
        keys,
        window,
    )
}

/// Reads one bounded block of `scope` from `sources`.
///
/// # What changed, and why it had to
///
/// This used to take a record limit and a base64 JSON offset a consumer could edit. Both were
/// wrong in ways that only show up in production: a record limit alone does not bound a response,
/// and an unauthenticated offset is a position a consumer can move itself to — including one
/// issued for another tenant. Both are now the shared contract's, so the decision log and the
/// event log cannot answer them differently.
///
/// Since WP-6.1b the records come from the legacy store and from the Host's consumer: the legacy
/// store first, then each consumer run, each from the position the cursor keeps for it.
pub fn read_with(
    sources: &Sources<'_>,
    scope: &Scope,
    keys: &CursorKeys,
    window: &Window,
) -> Result<Page, ReadError> {
    let store = sources.store;
    // Keyed and bound by the ledger's concrete ids, never by the names it was asked by (WP-6.3a).
    let scope = &canonical(sources, scope.clone())?;
    let (legacy, host_runs) = sources_of(sources, scope)?;
    // A stream nobody held is not an empty one (WP-6.3c, after the review).
    if let Scope::Stream { pdp_id, instance } = scope
        && legacy
        && !match store {
            Some(store) => store
                .stream_exists(pdp_id, instance)
                .map_err(|error| ReadError::Unavailable(error.to_string()))?,
            None => false,
        }
    {
        return Err(ReadError::NotHeld(format!(
            "this store holds no stream for `{pdp_id}/{instance}`"
        )));
    }
    // Without a legacy store there is nothing legacy to read: only the consumer's runs.
    let store = store.filter(|_| legacy);
    let segments = if let Some(store) = store {
        store
            .segments(scope)
            .map_err(|error| ReadError::Unavailable(error.to_string()))?
    } else {
        Vec::new()
    };
    // A legacy stream holds records above its acknowledged point as scratch, which the next batch
    // rolls back: none is ever read, so a tail never shows a record that later disappears
    // (WP-6.3a).
    let acked = match scope {
        Scope::Stream { pdp_id, instance } if let Some(store) = store => {
            store
                .stream_state(pdp_id, instance)
                .map_err(|error| ReadError::Unavailable(error.to_string()))?
                .acked
        }
        _ => 0,
    };
    let oldest_segment = segments.first().map(|(first, _)| *first).unwrap_or(0);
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

    let oldest_available = {
        let mut beginning = Cursor::beginning(API, &stream, &filters, until.clone());
        beginning.advance(
            &stream,
            Position {
                segment: oldest_segment,
                offset: 0,
            },
        );

        beginning
            .seal_v2(key, keys.now(), keys.lifetime())
            .map_err(ReadError::Offset)?
    };

    let mut cursor = match &window.from {
        Some(token) => Cursor::open_any(token, key, API, &stream, &filters, keys.now())
            .map_err(ReadError::Offset)?,
        None => {
            let mut beginning = Cursor::beginning(API, &stream, &filters, until.clone());
            beginning.advance(
                &stream,
                Position {
                    segment: oldest_segment,
                    offset: 0,
                },
            );

            beginning
        }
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
    // Where each record came from: `None` the legacy store, else the consumer run it was read of.
    let mut origins: Vec<Option<usize>> = Vec::new();
    let mut bytes = 0u64;
    let mut examined = 0usize;
    let mut bound_by_bytes = false;
    let mut end = Frontier::empty();

    if let Some(store) = store {
        let mut position = cursor.position(&stream);
        if position.segment == 0 {
            position.segment = oldest_segment;
        }
        // A position naming a segment that has left on the retention schedule. Answered, never
        // silently restarted at the beginning: a consumer that lost records must learn so.
        if position.segment < oldest_segment {
            return Err(ReadError::Expired {
                oldest: oldest_available,
                oldest_sequence: oldest_segment,
                requested_sequence: position.segment,
            });
        }

        for (first, path) in &segments {
            if *first < position.segment {
                continue;
            }
            if *first > position.segment {
                position.segment = *first;
                position.offset = 0;
            }
            let (found, next_offset) =
                read_segment(path, position.offset, limit - records.len())
                    .map_err(|error| ReadError::Unavailable(error.to_string()))?;
            // The byte bound is applied record by record, so a block never exceeds it — and a
            // single record larger than the whole budget is still returned, because refusing it
            // would stall the consumer forever at that position.
            let mut consumed = 0u64;
            let mut unacknowledged = false;
            for record in found {
                if record
                    .get("seq")
                    .and_then(Value::as_u64)
                    .unwrap_or(u64::MAX)
                    > acked
                {
                    unacknowledged = true;
                    break;
                }
                let size = serde_json::to_vec(&record)
                    .map(|held| held.len() as u64)
                    .unwrap_or(0);
                if !records.is_empty() && bytes + size > byte_budget {
                    bound_by_bytes = true;
                    break;
                }
                bytes += size;
                consumed += 1;
                examined += 1;
                records.push(record);
                origins.push(None);
            }
            position.offset = if bound_by_bytes || unacknowledged {
                position.offset + consumed
            } else {
                next_offset
            };
            if records.len() >= limit || bound_by_bytes || unacknowledged {
                break;
            }
        }
        cursor.advance(&stream, position);

        // The exclusive end this read observed: the sequence after the last record it returned,
        // or wherever it already stood when it returned none.
        let observed = records
            .last()
            .and_then(|record| record.get("seq").and_then(Value::as_u64))
            .map(|seq| seq + 1);
        if let Some(observed) = observed {
            cursor.frontier.cover(&stream, observed);
        }
        let held_through = cursor.frontier.covered_through(&stream);
        // Nothing acknowledged has no end beyond where the reader stands: scratch alone is no
        // `more` a reader would wait on forever (after the review).
        let end_at = end_of(store, scope)?
            .filter(|_| acked > 0)
            .map(|end| end.min(acked + 1));
        end.cover(&stream, end_at.unwrap_or(held_through));
    }

    // Then each consumer run, from where the cursor stands in it.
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
            if carried_copy_held(&value, CARRIED_FROM, &run.producer, &host_runs) {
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
            origins.push(Some(index));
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
        // One source a page: a legacy stream's or the consumer's runs (WP-6.3a), so paths never
        // pair across the two.
        let (mut proof, mut inclusion) = match store {
            Some(store) => legacy_proof(store, &records, &origins)?,
            None => (Vec::new(), Vec::new()),
        };
        let (host_proof, host_inclusion) = host_proof(
            sources.host,
            &host_runs,
            &records,
            &origins,
            permguard_core::domains::digest::DECISION_RECORD,
        )?;
        proof.extend(host_proof);
        inclusion.extend(host_inclusion);
        (proof, inclusion)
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
            // A producer stream is a contiguous run and its chain verifies across the block. A
            // tenant view is a subsequence — the records in between belong to other tenants and
            // are not disclosed — so the chain does not, and the inclusion paths are what there is.
            contiguous: matches!(scope, Scope::Stream { .. }),
            examined,
            // Nothing filters here yet, so the scan bound is never what stopped a block. The field
            // is reported rather than omitted because the contract is shared, and a consumer that
            // reads both stores reads one shape.
            scan_bounded: false,
        },
    })
}

/// The legacy envelopes of the streams the legacy records came from, each naming its format,
/// and the records' inclusion paths.
fn legacy_proof(
    store: &DecisionStore,
    records: &[Value],
    origins: &[Option<usize>],
) -> Result<(Vec<Value>, Vec<Value>), ReadError> {
    let legacy: Vec<Value> = records
        .iter()
        .zip(origins)
        .filter(|(_, origin)| origin.is_none())
        .map(|(record, _)| record.clone())
        .collect();
    // The envelopes of whichever streams these records came from. Read from the record itself
    // rather than from the request, so a tenant asking for a proof cannot name a stream it has no
    // records of.
    let mut streams: Vec<(String, String)> = legacy
        .iter()
        .filter_map(|record| {
            let stream = record.get("stream")?;
            Some((
                stream.get("id")?.as_str()?.to_owned(),
                stream.get("instance")?.as_str()?.to_owned(),
            ))
        })
        .collect();
    streams.sort();
    streams.dedup();
    // A proof that is quietly short is worse than no proof: the caller asked for evidence, got
    // a successful answer, and has fewer envelopes than records without being told which are
    // missing or why. A store it could not read is a refusal.
    let mut held = Vec::new();
    for (pdp_id, instance) in streams {
        held.extend(store.envelopes(&pdp_id, &instance).map_err(|error| {
            ReadError::Unavailable(format!(
                "the evidence for `{pdp_id}/{instance}` could not be read, and a proof missing \
                 part of itself must not be returned as one: {error}"
            ))
        })?);
    }
    if held.is_empty() {
        return Ok((Vec::new(), Vec::new()));
    }
    // Same rule for the paths themselves: one that will not render is one the caller cannot
    // check, and dropping it silently leaves a page whose proof covers fewer records than it
    // appears to.
    let mut rendered = Vec::with_capacity(legacy.len());
    for path in inclusion_paths(store, &legacy, &held) {
        rendered.push(serde_json::to_value(path).map_err(|error| {
            ReadError::Unavailable(format!("an inclusion path could not be rendered: {error}"))
        })?);
    }
    // Each entry names its format (owner decision of 2026-10-18): the JWS members unchanged.
    for envelope in &mut held {
        if let Some(object) = envelope.as_object_mut() {
            object.insert("format".to_owned(), Value::from(LEGACY_FORMAT));
        }
    }
    Ok((held, rendered))
}

/// The format of a legacy `proof[]` entry: the store's batch JWS.
pub const LEGACY_FORMAT: &str = "legacy-jws-v1";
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
    origins: &[Option<usize>],
    domain: &str,
) -> Result<(Vec<Value>, Vec<Value>), ReadError> {
    // The sequence of each record a run proves, by run.
    let mut seqs: Vec<(usize, u64)> = Vec::new();
    for (record, origin) in records.iter().zip(origins) {
        let Some(index) = origin else {
            continue;
        };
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

/// The exclusive end of a scope right now: one past its highest sequence.
///
/// `Ok(None)` is a scope with no segments — a legitimate answer, and the only one that may be read
/// as "there is nothing beyond here". A store that could not be read is an error, because the
/// caller turns this into `more`: a failure reported as absence tells a consumer it is caught up
/// when the truth is that nobody looked, and a consumer that believes it is caught up stops.
fn end_of(store: &DecisionStore, scope: &Scope) -> Result<Option<u64>, ReadError> {
    let segments = store.segments(scope).map_err(|error| {
        ReadError::Unavailable(format!(
            "the segments of this scope could not be listed: {error}"
        ))
    })?;
    let Some((_, last)) = segments.last() else {
        return Ok(None);
    };
    let (records, _) = read_segment(last, 0, usize::MAX).map_err(|error| {
        ReadError::Unavailable(format!(
            "the last segment of this scope could not be read: {error}"
        ))
    })?;

    Ok(records
        .last()
        .and_then(|record| record.get("seq").and_then(Value::as_u64))
        .map(|seq| seq + 1))
}

/// Builds the inclusion path of every record, against the batch that carried it.
///
/// The leaves of a batch include records of every tenant it touched, so the
/// tree is rebuilt from the **producer stream**, not from the page. That is the
/// point: the tenant never sees those records, and still gets a path that
/// reaches the root its signed envelope attests.
fn inclusion_paths(store: &DecisionStore, records: &[Value], proof: &[Value]) -> Vec<Inclusion> {
    let mut built = Vec::new();
    for record in records {
        let Some(seq) = record.get("seq").and_then(Value::as_u64) else {
            continue;
        };
        let Some(stream) = record.get("stream") else {
            continue;
        };
        let (Some(pdp_id), Some(instance)) = (
            stream.get("id").and_then(Value::as_str),
            stream.get("instance").and_then(Value::as_str),
        ) else {
            continue;
        };

        // Which batch carried it, and what that batch attested.
        let Some((first_seq, last_seq, root)) = covering(proof, seq, pdp_id, instance) else {
            continue;
        };
        let leaves = leaves_of(store, pdp_id, instance, first_seq, last_seq);
        let Some(index) = leaves.iter().position(|(leaf_seq, _)| *leaf_seq == seq) else {
            continue;
        };
        let digests: Vec<String> = leaves.into_iter().map(|(_, digest)| digest).collect();
        let Some(path) = merkle::path(&digests, index) else {
            continue;
        };

        built.push(Inclusion {
            seq,
            leaf: digests[index].clone(),
            root,
            path,
        });
    }

    built
}

/// The batch that covers `seq`, as its envelope attests it.
fn covering(proof: &[Value], seq: u64, pdp_id: &str, instance: &str) -> Option<(u64, u64, String)> {
    use base64::Engine as _;

    for signed in proof {
        let payload = signed.get("payload").and_then(Value::as_str)?;
        let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(payload)
            .ok()?;
        let envelope: Value = serde_json::from_slice(&bytes).ok()?;
        let stream = envelope.get("stream")?;
        if stream.get("id").and_then(Value::as_str) != Some(pdp_id)
            || stream.get("instance").and_then(Value::as_str) != Some(instance)
        {
            continue;
        }
        let first = envelope.get("first_seq").and_then(Value::as_u64)?;
        let last = envelope.get("last_seq").and_then(Value::as_u64)?;
        if (first..=last).contains(&seq) {
            let root = envelope
                .get("merkle_root")
                .and_then(Value::as_str)?
                .to_owned();

            return Some((first, last, root));
        }
    }

    None
}

/// The digests of one batch's records, in the order they were hashed.
fn leaves_of(
    store: &DecisionStore,
    pdp_id: &str,
    instance: &str,
    first_seq: u64,
    last_seq: u64,
) -> Vec<(u64, String)> {
    let scope = Scope::Stream {
        pdp_id: pdp_id.to_owned(),
        instance: instance.to_owned(),
    };
    let mut leaves = Vec::new();
    for (_, path) in store.segments(&scope).unwrap_or_default() {
        let Ok((records, _)) = read_segment(&path, 0, usize::MAX) else {
            continue;
        };
        for value in records {
            let Some(seq) = value.get("seq").and_then(Value::as_u64) else {
                continue;
            };
            if (first_seq..=last_seq).contains(&seq)
                && let Ok(digest) = record::digest_of(&value)
            {
                leaves.push((seq, digest));
            }
        }
    }
    leaves.sort_by_key(|(seq, _)| *seq);

    leaves
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod host_reads {
    //! WP-6.1b: the public reads over the legacy store and the Host's consumer.

    use std::sync::{Arc, Mutex};

    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
    use permguard_core::catalog::{Catalog, Selector};
    use permguard_host::composition::{ConsumedPage, StreamConsumerReads};
    use permguard_std::catalog::FileCatalog;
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
                    producer_host_id: hex(&run.run.producer),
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

        fn locate(&self, producer: &[u8; 16], run: &[u8; 16]) -> Result<Option<Resource>, String> {
            Ok(self
                .runs
                .lock()
                .unwrap()
                .iter()
                .find(|held| held.run.producer == *producer && held.run.run == *run)
                .map(|held| held.resource.clone()))
        }

        fn records(
            &self,
            _: &Resource,
            producer: &[u8; 16],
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
            producer: &[u8; 16],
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
            producer: &[u8; 16],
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
                producer: [producer; 16],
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
        store: DecisionStore,
        catalog: Arc<dyn Catalog>,
        consumer: StreamConsumer,
        held: Arc<Held>,
        keys: CursorKeys,
        resource: Resource,
    }

    impl Fixture {
        /// Two legacy records of `acme/governance`; two producers holding runs of its ledger.
        fn new(tag: &str) -> Self {
            let root = scratch(tag);
            let store = DecisionStore::open(root.join("store")).expect("a store");
            for seq in 1..=2 {
                store
                    .append(
                        "plane-a",
                        "i-1",
                        &json!({
                            "v": 1,
                            "kind": "decision",
                            "seq": seq,
                            "stream": {"id": "plane-a", "instance": "i-1"},
                            "store": {"zone": "acme", "ledger": "governance"},
                        }),
                    )
                    .expect("appended");
            }
            let catalog = FileCatalog::new(root.join("catalog"));
            let zone = catalog
                .create_zone("acme", permguard_core::identifier::Tenant::Application)
                .expect("a zone");
            let ledger = catalog
                .create_ledger(
                    permguard_core::identifier::Tenant::Application,
                    &Selector::Id(zone.id.clone()),
                    "governance",
                )
                .expect("a ledger");
            let resource = Resource::ledger(
                "data",
                permguard_core::identifier::Tenant::Application,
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
                            permguard_core::identifier::Tenant::Application,
                            "z",
                            "l",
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
            // Shipped whole: what a legacy stream read reads.
            store
                .acknowledge("plane-a", "i-1", 2, "sha256:held")
                .expect("acknowledged");
            Self {
                store,
                catalog: Arc::new(catalog),
                consumer: StreamConsumer::over(Arc::clone(&held) as Arc<dyn StreamConsumerReads>),
                held,
                keys: CursorKeys::from_root(ROOT, [1; 16], "decisions").expect("a cursor key"),
                resource,
            }
        }

        fn read(&self, scope: &Scope, window: &Window) -> Result<Page, ReadError> {
            read_with(
                &Sources {
                    store: Some(&self.store),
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
    /// for each, and never the legacy store, whose views were keyed by names; every record names
    /// its `host_id` and run.
    #[test]
    fn the_tenant_view_reads_the_host_runs_by_id_and_never_the_legacy_views() {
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
            "no legacy record of `acme/governance`, which carries the names"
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
                producer: [0xa1; 16],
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
                producer: [0xa1; 16],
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
                zone_id, ledger_id, ..
            } => Scope::Tenant {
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
                zone: "acme".to_owned(),
                ledger: "nowhere".to_owned(),
            },
            Scope::Tenant {
                zone: "elsewhere".to_owned(),
                ledger: "governance".to_owned(),
            },
            by_id(&Resource::ledger(
                "data",
                permguard_core::identifier::Tenant::Application,
                "00000000-0000-4000-8000-000000000001",
                "00000000-0000-4000-8000-000000000002",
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
        let Scope::Tenant { zone, ledger } = &held else {
            unreachable!("a tenant")
        };
        fixture
            .catalog
            .delete_ledger(
                permguard_core::identifier::Tenant::Application,
                &Selector::Id(zone.clone()),
                &Selector::Id(ledger.clone()),
            )
            .expect("deleted");
        let page = fixture.read(&held, &Window::default()).expect("a page");
        assert_eq!(named(&page).len(), 5);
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
                permguard_core::identifier::Tenant::Application,
                &Selector::Id(zone.clone()),
                &Selector::Id(ledger.clone()),
            )
            .expect("deleted");
        assert!(
            fixture
                .catalog
                .ledger_tombstone(
                    permguard_core::identifier::Tenant::Application,
                    &zone,
                    &ledger
                )
                .expect("reads")
                .is_some()
        );
        let recreated = fixture
            .catalog
            .create_ledger(
                permguard_core::identifier::Tenant::Application,
                &Selector::Id(zone.clone()),
                "governance",
            )
            .expect("recreated under the old name");
        assert_ne!(recreated.id, ledger, "an id is never reused");

        let by_ids = Scope::Tenant {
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
                permguard_core::identifier::Tenant::Application,
                &Selector::Id(zone.clone()),
                &Selector::parse("governance"),
                "audit",
            )
            .expect("renamed");
        let renamed = Scope::Tenant {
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
                permguard_core::identifier::Tenant::Application,
                &Selector::Id(zone),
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

    /// WP-6.3a: a legacy stream holds records above its acknowledged point as scratch the next
    /// batch rolls back; a tail reads none of them, so it never shows one that later disappears.
    #[test]
    fn a_tail_never_shows_a_record_above_the_acknowledged_point() {
        let fixture = Fixture::new("scratch");
        let stream = Scope::Stream {
            pdp_id: "plane-a".to_owned(),
            instance: "i-1".to_owned(),
        };
        let scratch = |seq: u64, kind: &str| {
            json!({
                "v": 1,
                "kind": kind,
                "seq": seq,
                "stream": {"id": "plane-a", "instance": "i-1"},
            })
        };
        fixture
            .store
            .append("plane-a", "i-1", &scratch(3, "decision"))
            .expect("written, never acknowledged");
        // And a later segment of scratch, as a rotation leaves it.
        std::fs::write(
            fixture
                .store
                .root()
                .join("streams/plane-a/i-1/seg-00000000000000000004.jsonl"),
            format!("{}\n", scratch(4, "decision")),
        )
        .expect("a later segment");
        let tail = fixture.read(&stream, &Window::default()).expect("a page");
        assert_eq!(
            named(&tail),
            vec![("plane-a".to_owned(), 1), ("plane-a".to_owned(), 2)]
        );
        assert!(!tail.more, "nothing acknowledged is left");
        // The producer resends another record at 3, which replaces the scratch.
        fixture
            .store
            .rollback_unacked("plane-a", "i-1", 2)
            .expect("rolled back");
        fixture
            .store
            .append("plane-a", "i-1", &scratch(3, "discontinuity"))
            .expect("appended");
        fixture
            .store
            .acknowledge("plane-a", "i-1", 3, "sha256:after")
            .expect("acknowledged");
        let next = fixture
            .read(
                &stream,
                &Window {
                    from: Some(tail.next),
                    ..Window::default()
                },
            )
            .expect("a page");
        assert_eq!(named(&next), vec![("plane-a".to_owned(), 3)]);
        assert_eq!(next.records[0]["kind"], json!("discontinuity"));
    }

    /// WP-6.3a, after the review: a legacy stream holding scratch and nothing acknowledged is
    /// empty and not `more`, so a reader does not wait on it forever.
    #[test]
    fn a_stream_holding_only_scratch_is_empty_and_not_more() {
        let fixture = Fixture::new("only-scratch");
        fixture
            .store
            .append(
                "plane-b",
                "i-1",
                &json!({"v": 1, "kind": "decision", "seq": 1, "stream": {"id": "plane-b", "instance": "i-1"}}),
            )
            .expect("written, never acknowledged");
        let page = fixture
            .read(
                &Scope::Stream {
                    pdp_id: "plane-b".to_owned(),
                    instance: "i-1".to_owned(),
                },
                &Window::default(),
            )
            .expect("a page");
        assert!(page.records.is_empty());
        assert!(!page.more);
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
    /// other pair reads the legacy store as before.
    #[test]
    fn a_stream_read_names_a_host_run() {
        let fixture = Fixture::new("stream");
        // Another run of the same producer, and a legacy stream under the run's very name: the
        // read takes neither.
        let resource = fixture.resource.clone();
        fixture
            .held
            .runs
            .lock()
            .unwrap()
            .push(run(&resource, 0xb2, 0x04, 1));
        fixture
            .store
            .append(
                &hex(&[0xb2; 16]),
                &hex(&[0x02; 16]),
                &json!({"v": 1, "kind": "decision", "seq": 9, "stream": {"id": "x", "instance": "y"}}),
            )
            .expect("appended");
        let page = fixture
            .read(
                &Scope::Stream {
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
        let legacy = fixture
            .read(
                &Scope::Stream {
                    pdp_id: "plane-a".to_owned(),
                    instance: "i-1".to_owned(),
                },
                &Window::default(),
            )
            .expect("a page");
        assert_eq!(
            named(&legacy),
            vec![("plane-a".to_owned(), 1), ("plane-a".to_owned(), 2)]
        );
        let neither = fixture
            .read(
                &Scope::Stream {
                    pdp_id: hex(&[0xb2; 16]),
                    instance: hex(&[0x09; 16]),
                },
                &Window::default(),
            )
            .expect_err("no such run, and no such legacy stream");
        assert!(matches!(neither, ReadError::NotHeld(_)), "{neither:?}");
        assert_eq!(
            refusal(&neither),
            (
                permguard_core::ErrorClass::NotFound,
                permguard_core::codes::stream::STREAM_UNKNOWN
            )
        );
    }

    /// WP-6.1b, owner decision: a Host record's proof is its sealed batch's JWS, named
    /// `host-batch-v1`, each batch once, and its path reaches the root that batch signs.
    #[test]
    fn a_host_proof_carries_the_sealed_batch_and_its_paths() {
        let fixture = Fixture::new("proof");
        let page = fixture
            .read(
                &Scope::Stream {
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

    /// WP-6.1b, owner decision: a legacy entry of a proof keeps its JWS members and names its
    /// format beside them; the stored envelope is not changed.
    #[test]
    fn a_legacy_proof_entry_names_its_format() {
        let fixture = Fixture::new("legacy-proof");
        // The envelope of the two legacy records: their stream, range and Merkle root.
        let leaves: Vec<String> = fixture
            .store
            .segments(&Scope::Stream {
                pdp_id: "plane-a".to_owned(),
                instance: "i-1".to_owned(),
            })
            .expect("segments")
            .iter()
            .flat_map(|(_, path)| read_segment(path, 0, usize::MAX).expect("read").0)
            .map(|record| record::digest_of(&record).expect("a digest"))
            .collect();
        let envelope = json!({
            "stream": {"id": "plane-a", "instance": "i-1"},
            "first_seq": 1,
            "last_seq": 2,
            "merkle_root": merkle::root(&leaves).expect("a root"),
        });
        let signed = json!({
            "protected": "e30",
            "payload": B64.encode(serde_json::to_vec(&envelope).expect("JSON")),
            "signature": "c2ln",
        });
        fixture
            .store
            .keep_envelope("plane-a", "i-1", 1, &signed)
            .expect("kept");
        let page = fixture
            .read(
                &Scope::Stream {
                    pdp_id: "plane-a".to_owned(),
                    instance: "i-1".to_owned(),
                },
                &Window {
                    proof: true,
                    ..Window::default()
                },
            )
            .expect("a page");
        let legacy: Vec<&Value> = page
            .proof
            .iter()
            .filter(|entry| entry["format"] == json!(LEGACY_FORMAT))
            .collect();
        assert_eq!(legacy.len(), 1);
        for member in ["protected", "payload", "signature"] {
            assert_eq!(legacy[0][member], signed[member], "{member} unchanged");
        }
        assert_eq!(page.proof.len(), 1, "a legacy stream's page alone");
        assert_eq!(
            fixture
                .store
                .envelopes("plane-a", "i-1")
                .expect("read")
                .first()
                .and_then(|entry| entry.get("format")),
            None,
            "the stored envelope is unchanged"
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
            pdp_id: "plane-a".to_owned(),
            instance: "i-1".to_owned(),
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
