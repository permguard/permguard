// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Reading events back: bounded, filtered, and honest about what it proves.
//!
//! # One copy, read where it was received
//!
//! The records are the runs the Host's consumer received of each ledger, under
//! `streams/<type>/<version>/consumer/tenants/<tenant>/`, the only copy of their bytes
//! (`req1-iam-community.md`, Tenants on the volume): a read names positions in them, a run and a
//! sequence, by the ledger's concrete ids, in the tenant the read names and that tenant's runs
//! alone, and copies nothing.
//!
//! # Filtering does not stall pagination
//!
//! A page may legitimately match nothing while still advancing over the positions it examined —
//! and a consumer that stopped on "empty" would stop in the middle of a ledger whose next run is
//! full of what it asked for. So `next` advances over non-matching positions, the scan work is
//! bounded separately from the records returned, and a consumer stops from `next`, `more` and its
//! own `until`. Never from emptiness.
//!
//! # `event_type` is a first-class filter, not a predicate over everything
//!
//! Listing one type must not scan and decode every other type retained for the ledger. When the
//! filter names types, the read walks the [type index](super::index) and reads only the positions
//! it names; when it names none, it walks the runs. The two are the same contract with different
//! costs, and the difference is visible in `coverage.examined`.
//!
//! # What a filtered block does not claim
//!
//! Chain completeness. The chain links adjacent records of one producer, and a filtered view is a
//! subsequence — so `coverage.contiguous` is false and the inclusion paths are what a reader
//! verifies with. Claiming otherwise for a view that cannot prove it is the one thing a store
//! holding evidence must not do.

use permguard_stream::cursor::{
    Cursor, CursorError, Position, filter_digest, open_watermark, seal_watermark,
};

use crate::decisions::cursorkey::CursorKeys;
use permguard_stream::{Block, Coverage, Frontier, Window};
use serde_json::Value;

use super::index::EventIndex;
use crate::decisions::read::{HostRun, Originals, host_key, ledger_resource, producer_of};
use permguard_core::identifier::{LedgerId, Tenant, ZoneId, read_hex};
use permguard_host::composition::StreamConsumer;

/// The API family an event-log offset belongs to.
pub const API: &str = permguard_core::domains::interface::EVENTS_NATIVE_V1ALPHA1;

/// Where a carried record names the place it was first written (BUG-0398).
const CARRIED_FROM: &[&str] = &["stream", "producer", "carried_from"];

/// How many records a read takes of a run at a time.
const PAGE: usize = 64;

/// Which records a reader is asking for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Scope {
    /// One run of a ledger the Host's consumer holds, by its producer's class, `host_id` and the
    /// run's id: the privileged read of one producer's chain.
    Stream {
        /// The tenant the zone belongs to, whose runs alone are read.
        tenant: Tenant,
        zone: String,
        ledger: String,
        class: String,
        producer: String,
        instance: String,
    },
    /// One ledger's records, from every run of it.
    Tenant {
        /// The tenant the zone belongs to, whose runs alone are read.
        tenant: Tenant,
        zone: String,
        ledger: String,
    },
}

impl Scope {
    /// A stable name for this scope, which an offset is bound to.
    pub fn key(&self) -> String {
        match self {
            Self::Stream {
                tenant,
                zone,
                ledger,
                class,
                producer,
                instance,
            } => format!("stream:{tenant}:{zone}:{ledger}:{class}:{producer}:{instance}"),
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

    /// The zone and the ledger the scope reads, a stream living inside a ledger.
    pub fn ledger(&self) -> (&str, &str) {
        match self {
            Self::Stream { zone, ledger, .. } | Self::Tenant { zone, ledger, .. } => (zone, ledger),
        }
    }
}

/// What a reader is narrowing to.
///
/// Every field is optional and every one that is set narrows: there is no filter here that widens
/// what a scope may return, because the scope is the authorization boundary and a filter is not.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Filters {
    /// The registered event types, exact. Empty means every type the scope holds.
    pub event_types: Vec<String>,
    /// One producer's records inside a tenant view.
    pub producer: Option<String>,
    /// One incarnation of that producer.
    pub instance: Option<String>,
    /// The profile the submission selected.
    pub profile: Option<String>,
    /// One addressed policy partition.
    pub policy_partition: Option<String>,
    /// The runtime's own word for what happened.
    pub kind: Option<String>,
    /// One occurrence, by the identifier its caller stated.
    pub event_id: Option<String>,
    /// The earliest occurrence time, inclusive, as a canonical instant.
    pub since: Option<String>,
    /// The latest occurrence time, inclusive.
    pub until_time: Option<String>,
    /// One Dogwood history key, by its digest.
    pub history: Option<String>,
}

impl Filters {
    /// The canonical form a cursor binds.
    ///
    /// Normalized here and nowhere else: two spellings of one filter set must produce one digest,
    /// or a consumer would find its own cursor refused because it listed two types in the other
    /// order. Sorted, deduplicated, and with absent fields absent rather than null.
    pub fn canonical(&self) -> Value {
        let mut types = self.event_types.clone();
        types.sort();
        types.dedup();

        let mut held = serde_json::Map::new();
        held.insert("event_types".to_owned(), serde_json::json!(types));
        for (name, value) in [
            ("producer", &self.producer),
            ("instance", &self.instance),
            ("profile", &self.profile),
            ("policy_partition", &self.policy_partition),
            ("kind", &self.kind),
            ("event_id", &self.event_id),
            ("since", &self.since),
            ("until_time", &self.until_time),
            ("history", &self.history),
        ] {
            if let Some(held_value) = value {
                held.insert(name.to_owned(), serde_json::json!(held_value));
            }
        }

        Value::Object(held)
    }

    /// The digest a cursor is bound to.
    pub fn digest(&self) -> String {
        filter_digest(&self.canonical())
    }

    /// Whether anything narrows at all.
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    /// Whether one record matches.
    fn matches(&self, record: &Value) -> bool {
        let text = |path: &[&str]| -> Option<&str> {
            let mut held = record;
            for segment in path {
                held = held.get(*segment)?;
            }

            held.as_str()
        };
        let same = |asked: &Option<String>, path: &[&str]| match asked {
            Some(asked) => text(path) == Some(asked.as_str()),
            None => true,
        };

        if !self.event_types.is_empty() {
            let held = text(&["event_type"]).unwrap_or_default();
            if !self.event_types.iter().any(|asked| asked == held) {
                return false;
            }
        }
        if !same(&self.producer, &["stream", "producer", "id"])
            || !same(&self.instance, &["stream", "producer", "instance"])
            || !same(&self.profile, &["profile"])
            || !same(&self.kind, &["kind"])
            || !same(&self.event_id, &["event_id"])
            || !same(&self.history, &["history_key", "digest"])
        {
            return false;
        }
        if let Some(partition) = &self.policy_partition {
            let held = record
                .get("policy_partitions")
                .and_then(Value::as_array)
                .map(|items| {
                    items
                        .iter()
                        .filter_map(Value::as_str)
                        .any(|held| held == partition)
                })
                .unwrap_or(false);
            if !held {
                return false;
            }
        }
        // Compared as text, which is exact because the instants are canonical: one spelling, fixed
        // width, UTC. Parsing them to compare would be the same comparison with a failure mode.
        let occurred = text(&["occurred_at"]).unwrap_or_default();
        if let Some(since) = &self.since
            && occurred < since.as_str()
        {
            return false;
        }
        if let Some(until) = &self.until_time
            && occurred > until.as_str()
        {
            return false;
        }

        true
    }
}

/// A time bound of a read, `name`, as the canonical UTC instant every record carries: any RFC
/// 3339 instant is accepted, an offset applied, and anything else refused, naming the parameter
/// (BUG-0138). Two spellings of one instant select the same records, and a value that is not one
/// never answers a wrong page.
pub fn instant(name: &str, value: Option<String>) -> Result<Option<String>, String> {
    value
        .map(|value| {
            permguard_core::time::from_rfc3339(&value)
                .map(permguard_core::time::to_rfc3339)
                .ok_or_else(|| {
                    format!(
                        "`{name}` is not an RFC 3339 instant: `{value}`; write one like \
                         2026-08-01T00:00:00Z"
                    )
                })
        })
        .transpose()
}

/// Why a read was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReadError {
    /// The offset is not usable here.
    Offset(CursorError),
    /// The offset is older than what is held; here is where to resume, and how much was lost.
    Expired {
        oldest: String,
        oldest_sequence: u64,
        requested_sequence: u64,
    },
    /// The store could not answer.
    Unavailable(String),
    /// The scope named does not resolve to a ledger this plane holds.
    ///
    /// Distinct from an empty page, and the distinction is the point: a page with no records says
    /// this ledger recorded nothing, and that is a statement about the data. A scope that does not
    /// resolve is a statement about the request, and answering it with an empty page would let a
    /// mistyped or wrongly-shaped scope read as an audit trail with nothing in it.
    Unknown(String),
    /// A run the Host's consumer does not hold: `not_found`, never an empty complete page
    /// (WP-6.3c, after the review).
    NotHeld(String),
    /// The search gave up before reaching the end of its snapshot.
    ///
    /// Distinct from "not found", and it has to be: a lookup that walked its bound and stopped has
    /// established nothing about whether the record is there. Returning `None` for it would turn a
    /// bound this code chose into a statement about the caller's data.
    SearchExhausted {
        /// How many pages were walked before giving up.
        pages: usize,
        /// Where a caller may resume the search from.
        resume: String,
    },
}

impl std::fmt::Display for ReadError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Offset(error) => write!(formatter, "{error}"),
            Self::Unknown(detail) | Self::NotHeld(detail) => write!(formatter, "{detail}"),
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
            Self::Unavailable(detail) => write!(formatter, "{detail}"),
            Self::SearchExhausted { pages, resume } => write!(
                formatter,
                "this lookup walked {pages} pages without reaching the end of the store and \
                 stopped: whether the record is here is not established. Resume from `{resume}`"
            ),
        }
    }
}

impl std::error::Error for ReadError {}

/// One page of events.
pub type Page = Block<Value>;
/// Where a read finds its events: the Host's consumer of the event stream, when one is composed
/// (WP-6.2b); the catalog that names a zone's tenant; and the type index, on a volume.
#[derive(Clone, Copy)]
pub struct Sources<'a> {
    pub host: Option<&'a StreamConsumer>,
    pub catalog: Option<&'a std::sync::Arc<dyn crate::catalog::Catalog>>,
    /// The event-type index; `None` on a backend with no volume, where a typed read walks the
    /// runs.
    pub index: Option<&'a EventIndex>,
}

/// The consumer runs `scope` covers: a stream scope naming a data plane's `host_id` and a run
/// the consumer holds reads that run alone; a tenant scope every run of its ledger by producer
/// and opening order (WP-6.2b, as WP-6.1b), read from its tenant's directory alone.
pub(crate) fn runs_of(sources: &Sources<'_>, scope: &Scope) -> Result<Vec<HostRun>, ReadError> {
    let Some(host) = sources.host else {
        return Ok(Vec::new());
    };
    let (tenant, zone, ledger, only) = match scope {
        Scope::Stream {
            tenant,
            zone,
            ledger,
            class,
            producer,
            instance,
        } => {
            let (Some(producer), Some(run)) = (producer_of(producer), read_hex(instance)) else {
                return Ok(Vec::new());
            };
            if class != permguard_events::PRODUCER_CLASS_DATA_PLANE {
                return Ok(Vec::new());
            }
            (tenant, zone, ledger, Some((producer, run)))
        }
        Scope::Tenant {
            tenant,
            zone,
            ledger,
        } => (tenant, zone, ledger, None),
    };
    let resource = ledger_resource(*tenant, zone, ledger);
    Ok(host
        .runs(&resource)
        .map_err(ReadError::Unavailable)?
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

/// Reads one bounded, filtered block of `scope` from `sources`: each consumer run, from the
/// position the cursor keeps for it (WP-6.2b); by the type index when the filters name types and
/// an index is kept.
pub fn read_with(
    sources: &Sources<'_>,
    scope: &Scope,
    filters: &Filters,
    keys: &CursorKeys,
    window: &Window,
) -> Result<Page, ReadError> {
    let host_runs = runs_of(sources, scope)?;
    // A run nobody held is not an empty one (WP-6.3c, after the review).
    if let Scope::Stream { .. } = scope
        && host_runs.is_empty()
    {
        return Err(ReadError::NotHeld(
            "the Host's stream holds no such run in this ledger".to_owned(),
        ));
    }
    let index = sources.index.filter(|_| !filters.event_types.is_empty());
    // A run the consumer no longer holds leaves no positions behind.
    if let (Some(index), Scope::Tenant { .. }, Some(held)) = (index, scope, host_runs.first()) {
        let runs: Vec<_> = host_runs.iter().map(|held| held.run.clone()).collect();
        index
            .retain(&held.resource, &runs)
            .map_err(ReadError::Unavailable)?;
    }
    let stream = scope.key();
    let bound = filters.digest();
    // The resource's own key (WP-3.3): an offset of one resource never opens under another's.
    let key = &keys
        .for_resource(&stream)
        .map_err(|error| ReadError::Unavailable(error.to_string()))?;

    // The export's bound, when this read is one: a watermark this server sealed for exactly this
    // read, or refused like a `from` of another (BUG-0490).
    let until = window
        .until
        .as_deref()
        .map(|token| open_watermark(token, key, API, &stream, &bound))
        .transpose()
        .map_err(ReadError::Offset)?;

    let oldest_available = Cursor::beginning(API, &stream, &bound, until.clone())
        .seal_v2(key, keys.now(), keys.lifetime())
        .map_err(ReadError::Offset)?;

    let mut cursor = match &window.from {
        Some(token) => Cursor::open_any(token, key, API, &stream, &bound, keys.now())
            .map_err(ReadError::Offset)?,
        None => Cursor::beginning(API, &stream, &bound, until.clone()),
    };
    // An export declares its bound on its second page — the first could not have, because the
    // bound is that page's own watermark. Once declared it cannot be changed or dropped.
    match (&cursor.until, &until) {
        (Some(held), Some(asked)) if held != asked => {
            return Err(ReadError::Offset(CursorError::WrongFilters));
        }
        (Some(_), None) => return Err(ReadError::Offset(CursorError::WrongFilters)),
        _ => cursor.until.clone_from(&until),
    }

    let mut records: Vec<Value> = Vec::new();
    // The consumer run each record was read of.
    let mut origins: Vec<usize> = Vec::new();
    let mut examined = 0usize;
    let mut scan_bounded = false;
    let mut stopped_early = false;
    let mut end = Frontier::empty();
    let limit = window.records();
    let budget = window.bytes();
    let mut bytes = 0u64;
    for (at_run, held) in host_runs.iter().enumerate() {
        let run = &held.run;
        // An export reads a run up to the end its bound names, and a run its bound does not name
        // belongs to a later export (after the review).
        let last = match &until {
            Some(bound) => match bound.covered_through(&held.key) {
                0 => continue,
                through => run.acked.min(through - 1),
            },
            None => run.acked,
        };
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
        // Nothing readable left in the run: the reader has observed all of it.
        if from > last {
            cursor.frontier.cover(&held.key, last + 1);
            continue;
        }
        if stopped_early || scan_bounded {
            continue;
        }
        let host = sources
            .host
            .ok_or_else(|| ReadError::Unavailable("no consumer is composed".to_owned()))?;
        // The positions to read: those the type index names, or the whole run from `from`.
        let positions = match index {
            Some(index) => match index
                .positions(
                    host,
                    &held.resource,
                    run,
                    &filters.event_types,
                    (from, last),
                    &mut examined,
                )
                .map_err(ReadError::Unavailable)?
            {
                Some(positions) => Some(positions),
                // The index stopped at the examination bound: the next read goes on from here.
                None => {
                    scan_bounded = true;
                    continue;
                }
            },
            None => None,
        };
        let mut matched = Matched {
            records: &mut records,
            origins: &mut origins,
            examined: &mut examined,
            bytes: &mut bytes,
            limit,
            budget,
            run: at_run,
        };
        let walked = match positions {
            Some(positions) => {
                matched.positions(sources, &host_runs, held, filters, (&positions, last))?
            }
            None => matched.walk(sources, &host_runs, held, filters, from, last)?,
        };
        let next = match walked {
            Walked::Through { next } => next,
            Walked::Stopped { next } => {
                stopped_early = true;
                next
            }
            Walked::Bounded { next } => {
                scan_bounded = true;
                next
            }
        };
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
    let more = permguard_stream::more(until.as_ref(), &observed_frontier, &end)
        || stopped_early
        || scan_bounded;

    let (proof, inclusion) = if window.proof {
        crate::decisions::read::host_proof(
            sources.host,
            &host_runs,
            &records,
            &origins,
            permguard_core::domains::digest::EVENT_RECORD,
        )
        .map_err(|error| ReadError::Unavailable(error.to_string()))?
    } else {
        (Vec::new(), Vec::new())
    };

    Ok(Page {
        records,
        next: cursor
            .seal_v2(key, keys.now(), keys.lifetime())
            .map_err(ReadError::Offset)?,
        oldest_available,
        // A finite export keeps echoing the snapshot it is bounded by. Returning the moving
        // current end on later pages invites a client to replace its bound and create an export
        // that never finishes on a busy ledger.
        high_watermark: seal_watermark(until.as_ref().unwrap_or(&end), key, API, &stream, &bound)
            .map_err(ReadError::Offset)?,
        more,
        proof,
        inclusion,
        coverage: Coverage {
            // A contiguous run of one producer, and only when nothing narrowed it: anything else
            // is a subsequence whose chain does not link across the gaps.
            contiguous: matches!(scope, Scope::Stream { .. }) && filters.is_empty(),
            examined,
            scan_bounded,
        },
    })
}

/// How a walk of one run ended.
enum Walked {
    /// The run was read to `next`: through its last position, or as far as it still holds.
    Through { next: u64 },
    /// The page filled: the run goes on from `next`.
    Stopped { next: u64 },
    /// The examination bound was reached: the run goes on from `next`.
    Bounded { next: u64 },
}

/// What a page has gathered so far, and its bounds.
struct Matched<'a> {
    records: &'a mut Vec<Value>,
    origins: &'a mut Vec<usize>,
    examined: &'a mut usize,
    bytes: &'a mut u64,
    limit: usize,
    budget: u64,
    /// The run being read, by its place among the read's runs.
    run: usize,
}

impl Matched<'_> {
    /// Examines the record at `seq`: kept when it matches, as the page's bounds allow. `Some` when
    /// the walk stops before it.
    fn examine(
        &mut self,
        originals: &mut Originals<'_>,
        held: &HostRun,
        filters: &Filters,
        (seq, bytes_of): (u64, Vec<u8>),
    ) -> Result<Option<Walked>, ReadError> {
        if *self.examined >= permguard_stream::window::MAX_EXAMINED {
            return Ok(Some(Walked::Bounded { next: seq }));
        }
        *self.examined += 1;
        let value: Value = serde_json::from_slice(&bytes_of).map_err(|error| {
            ReadError::Unavailable(format!("a record of the Host's stream: {error}"))
        })?;
        // A copy of an event this view reads where it was first written (BUG-0398).
        if !filters.matches(&value)
            || originals
                .hold(&value, CARRIED_FROM, &held.run.producer)
                .map_err(ReadError::Unavailable)?
        {
            return Ok(None);
        }
        let size = bytes_of.len() as u64;
        if !self.records.is_empty() && *self.bytes + size > self.budget {
            return Ok(Some(Walked::Stopped { next: seq }));
        }
        *self.bytes += size;
        self.records.push(value);
        self.origins.push(self.run);
        if self.records.len() >= self.limit {
            return Ok(Some(Walked::Stopped { next: seq + 1 }));
        }
        Ok(None)
    }

    /// Walks `held` from `from` through `last`, every record examined.
    fn walk(
        &mut self,
        sources: &Sources<'_>,
        runs: &[HostRun],
        held: &HostRun,
        filters: &Filters,
        from: u64,
        last: u64,
    ) -> Result<Walked, ReadError> {
        let host = sources
            .host
            .ok_or_else(|| ReadError::Unavailable("no consumer is composed".to_owned()))?;
        let mut originals = Originals::new(host, runs);
        let mut next = from;
        while next <= last {
            let page = host
                .records(
                    &held.resource,
                    &held.run.producer,
                    &held.run.run,
                    next,
                    PAGE,
                )
                .map_err(ReadError::Unavailable)?;
            if page.records.is_empty() {
                break;
            }
            for (seq, bytes_of) in page.records {
                if seq > last {
                    return Ok(Walked::Through { next: last + 1 });
                }
                if let Some(stopped) =
                    self.examine(&mut originals, held, filters, (seq, bytes_of))?
                {
                    return Ok(stopped);
                }
                next = seq + 1;
            }
        }
        Ok(Walked::Through { next })
    }

    /// Reads only the records at `positions` of `held`, which the type index named through
    /// `last`.
    fn positions(
        &mut self,
        sources: &Sources<'_>,
        runs: &[HostRun],
        held: &HostRun,
        filters: &Filters,
        (positions, last): (&[u64], u64),
    ) -> Result<Walked, ReadError> {
        let host = sources
            .host
            .ok_or_else(|| ReadError::Unavailable("no consumer is composed".to_owned()))?;
        let mut originals = Originals::new(host, runs);
        for chunk in positions.chunks(PAGE) {
            let found = host
                .records_at(&held.resource, &held.run.producer, &held.run.run, chunk)
                .map_err(ReadError::Unavailable)?;
            for record in found {
                if let Some(stopped) = self.examine(&mut originals, held, filters, record)? {
                    return Ok(stopped);
                }
            }
        }
        Ok(Walked::Through { next: last + 1 })
    }
}

/// One occurrence, by the identifier its caller stated.
///
/// Bounded like any other read: the search walks a finite snapshot and stops, so "no such event"
/// is an answer rather than a command that never returns on a ledger that keeps growing.
pub fn get(
    sources: &Sources<'_>,
    scope: &Scope,
    event_id: &str,
    key: &CursorKeys,
) -> Result<Option<Value>, ReadError> {
    let filters = Filters {
        event_id: Some(event_id.to_owned()),
        ..Filters::default()
    };
    let mut window = Window {
        limit_records: permguard_stream::window::MAX_RECORDS,
        ..Window::default()
    };
    // The bound this search is of. Records written after it are not in it, which is the correct
    // answer for a question asked at a moment.
    let mut snapshot = None;
    let mut resume = String::new();
    for _ in 0..SEARCH_PAGES {
        let page = read_with(sources, scope, &filters, key, &window)?;
        if let Some(found) = page.records.into_iter().next() {
            return Ok(Some(found));
        }
        if snapshot.is_none() {
            snapshot = Some(page.high_watermark);
            window.until.clone_from(&snapshot);
        }
        if !page.more {
            // Reached the end of the snapshot without a match. *This* is "not here".
            return Ok(None);
        }
        resume.clone_from(&page.next);
        window.from = Some(page.next);
    }

    // The bound ran out first. Saying `None` here would report a limit this code chose as an
    // absence in the caller's data — the one answer a lookup must never invent.
    Err(ReadError::SearchExhausted {
        pages: SEARCH_PAGES,
        resume,
    })
}

/// How many pages a single-record lookup walks before it stops and says so.
const SEARCH_PAGES: usize = 10_000;
/// Turns the scope a reader named into the one the records are keyed by.
///
/// # Why a read has to do this at all
///
/// A record is written under the zone and ledger **identities**, because those are what a rename
/// cannot move. A reader names whichever of the two they have — a name from the catalog listing, an
/// identity from a previous answer — and `Selector` already reads either, everywhere else in this
/// product. Here it did not: a name went to the store verbatim, matched nothing, and came back as
/// an empty page.
///
/// An empty page is the dangerous answer. It is indistinguishable from a ledger that recorded
/// nothing, so somebody auditing a trail concludes nothing happened when what actually happened is
/// that they typed the form this path did not accept. A scope that does not resolve is a refusal,
/// and an unknown one says so.
///
/// # Why an identity is not looked up
///
/// An identity is already the key the records carry, so resolving it would only be asking the
/// catalog to agree — and the catalog is the wrong authority for that question. A ledger deleted
/// from the catalog keeps its records in this store until retention removes them, and that is
/// deliberate: deleting a configuration must not destroy evidence early. Requiring the lookup made
/// the deletion do exactly that — the records were still here, and nothing could name them any
/// more. So an identity addresses the store directly, and only a *name* needs the catalog to say
/// what it stands for.
fn identify(
    catalog: &std::sync::Arc<dyn crate::catalog::Catalog>,
    tenant: Tenant,
    zone: &str,
    ledger: &str,
) -> Result<(String, String), ReadError> {
    use permguard_core::catalog::Selector;

    let (selected_zone, selected_ledger): (Selector<ZoneId>, Selector<LedgerId>) =
        (Selector::parse(zone), Selector::parse(ledger));
    // Both already identities: nothing to resolve, and nothing to ask.
    if let (Selector::Id(zone), Selector::Id(ledger)) = (&selected_zone, &selected_ledger) {
        return Ok((zone.to_string(), ledger.to_string()));
    }

    // In the read's tenant alone: a zone of another tenant names nothing here.
    let found = catalog.get_zone(tenant, &selected_zone).and_then(|found| {
        let held = catalog.get_ledger(tenant, &Selector::Id(found.id), &selected_ledger)?;
        Ok((found.id.to_string(), held.id.to_string()))
    });

    found.map_err(|_| {
        ReadError::Unknown(format!(
            "`{zone}/{ledger}` is not a ledger this plane holds in the tenant `{tenant}`. A zone \
             and a ledger may be named by name or by identity, and neither form matched"
        ))
    })
}

/// Whether a tenant named by ids is a ledger anything holds or held: the catalog, or the Host's
/// consumer. Ids nobody ever held are no ledger, and a read of them is
/// answered `scope_unknown`, never an empty page; a ledger deleted from the catalog keeps its
/// events readable by its old ids (BUG-0150).
pub fn held_by_ids(
    catalog: Option<&std::sync::Arc<dyn crate::catalog::Catalog>>,
    sources: &Sources<'_>,
    tenant: Tenant,
    zone: &str,
    ledger: &str,
) -> Result<bool, ReadError> {
    use permguard_core::catalog::Selector;

    // Only ids are taken as given: a name either resolved through the catalog or, with no
    // catalog composed, is the store's own key.
    let (zone_id @ Selector::Id(_), ledger_id @ Selector::Id(_)) =
        (Selector::parse(zone), Selector::parse(ledger))
    else {
        return Ok(true);
    };
    let catalogued =
        catalog.is_some_and(|catalog| catalog.get_ledger(tenant, &zone_id, &ledger_id).is_ok());
    if catalogued {
        return Ok(true);
    }
    let scope = Scope::Tenant {
        tenant,
        zone: zone.to_owned(),
        ledger: ledger.to_owned(),
    };
    Ok(!runs_of(sources, &scope)?.is_empty())
}

/// The scope a read is served from, with its zone and ledger canonicalized.
///
/// Both shapes carry a zone and a ledger, and both are keyed by identity in the store, so both are
/// resolved. `Stream` used to be returned untouched, which meant the privileged deployment-wide
/// read — the one an auditor reaches for — answered a named scope with an empty page while the
/// records sat under their identities.
pub fn canonical(
    catalog: Option<&std::sync::Arc<dyn crate::catalog::Catalog>>,
    scope: Scope,
) -> Result<Scope, ReadError> {
    let Some(catalog) = catalog else {
        return Ok(scope);
    };

    match scope {
        Scope::Tenant {
            tenant,
            zone,
            ledger,
        } => {
            let (zone, ledger) = identify(catalog, tenant, &zone, &ledger)?;

            Ok(Scope::Tenant {
                tenant,
                zone,
                ledger,
            })
        }
        Scope::Stream {
            tenant,
            zone,
            ledger,
            class,
            producer,
            instance,
        } => {
            let (zone, ledger) = identify(catalog, tenant, &zone, &ledger)?;

            Ok(Scope::Stream {
                tenant,
                zone,
                ledger,
                class,
                producer,
                instance,
            })
        }
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    /// BUG-0350: an instant whose offset or leap second carries it past year 9999 is refused, as
    /// its spelling in year 10000 is, rather than read as text that sorts before every record.
    #[test]
    fn an_instant_past_year_9999_is_refused_however_it_is_spelt() {
        for value in [
            "9999-12-31T23:59:60Z",
            "9999-12-31T23:00:00-02:00",
            "9999-12-31T22:00:00-02:00",
            "10000-01-01T00:00:00Z",
        ] {
            let refused = instant("since", Some(value.to_owned())).expect_err(value);
            assert!(
                refused.contains("`since` is not an RFC 3339 instant"),
                "{refused}"
            );
        }
        assert_eq!(
            instant("since", Some("9999-12-31T21:59:59-02:00".to_owned())),
            Ok(Some("9999-12-31T23:59:59Z".to_owned()))
        );
    }
    use crate::catalog::Catalog;
    use crate::catalog::files::FileCatalog;
    use permguard_core::catalog::Selector;

    /// A catalog holding one zone and one ledger, so a test can ask for either form.
    pub(super) fn catalog(tag: &str) -> (std::sync::Arc<dyn Catalog>, String, String) {
        // The process and thread in the name: two runs of the suite at once must not share a root.
        let root = std::env::temp_dir().join(format!(
            "permguard-scope-{tag}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("the catalog root is created");

        let catalog = FileCatalog::new(&root);
        let zone = catalog
            .create_zone("acme", permguard_core::identifier::Tenant::Platform)
            .expect("the zone is created");
        let ledger = catalog
            .create_ledger(
                permguard_core::identifier::Tenant::Platform,
                &Selector::Id(zone.id),
                "agent-governance",
            )
            .expect("the ledger is created");

        (
            std::sync::Arc::new(catalog),
            zone.id.to_string(),
            ledger.id.to_string(),
        )
    }

    /// A scope named by name reads the same records as one named by identity.
    ///
    /// # Why this is worth pinning
    ///
    /// Records are keyed by identity, because that is what a rename cannot move. Readers name
    /// whichever of the two they have, and `Selector` reads either everywhere else in this product.
    /// Here it did not: a name went to the store verbatim and matched nothing, and the answer was
    /// an empty page — indistinguishable from a ledger that recorded nothing. Somebody auditing a
    /// trail would have concluded that nothing happened.
    #[test]
    fn a_scope_named_by_name_resolves_to_the_one_records_are_keyed_by() {
        let (catalog, zone_id, ledger_id) = catalog("by-name");

        let by_name = canonical(
            Some(&catalog),
            Scope::Tenant {
                tenant: permguard_core::identifier::Tenant::Platform,
                zone: "acme".to_owned(),
                ledger: "agent-governance".to_owned(),
            },
        )
        .expect("a ledger the catalog holds resolves");
        let by_id = canonical(
            Some(&catalog),
            Scope::Tenant {
                tenant: permguard_core::identifier::Tenant::Platform,
                zone: zone_id.clone(),
                ledger: ledger_id.clone(),
            },
        )
        .expect("an identity resolves to itself");

        assert_eq!(
            by_name, by_id,
            "the two forms must address one ledger, or a reader's choice of spelling changes the \
             answer"
        );
        assert_eq!(
            by_name,
            Scope::Tenant {
                tenant: permguard_core::identifier::Tenant::Platform,
                zone: zone_id,
                ledger: ledger_id
            },
            "and both resolve to the identity, which is what the records carry"
        );
    }

    /// A scope nobody holds is refused, never answered with an empty page.
    #[test]
    fn a_scope_that_does_not_resolve_is_refused_rather_than_empty() {
        let (catalog, zone_id, _) = catalog("unknown");

        for (zone, ledger) in [
            ("acme", "no-such-ledger"),
            ("no-such-zone", "agent-governance"),
            (zone_id.as_str(), "no-such-ledger"),
        ] {
            let refused = canonical(
                Some(&catalog),
                Scope::Tenant {
                    tenant: permguard_core::identifier::Tenant::Platform,
                    zone: zone.to_owned(),
                    ledger: ledger.to_owned(),
                },
            );
            assert!(
                matches!(refused, Err(ReadError::Unknown(_))),
                "`{zone}/{ledger}` is not held, and an empty page would read as an empty ledger"
            );
        }
    }

    /// A build with no catalog has no names to resolve, and passes the scope through.
    #[test]
    fn without_a_catalog_the_scope_is_left_as_it_was_given() {
        let scope = Scope::Tenant {
            tenant: permguard_core::identifier::Tenant::Platform,
            zone: "acme".to_owned(),
            ledger: "agent-governance".to_owned(),
        };
        assert_eq!(
            canonical(None, scope.clone()).expect("no catalog is not a refusal"),
            scope
        );
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod scope_tests {
    use super::tests::catalog;
    use super::*;
    use permguard_core::catalog::Selector;

    /// The privileged stream read is resolved too, not returned as it was named.
    ///
    /// # Why this needed its own case
    ///
    /// Only `Tenant` used to be resolved, and `Stream` fell through untouched. `Stream` is the
    /// deployment-wide read — the one an auditor reaches for to verify a producer's chain end to
    /// end — so the shape that mattered most was the one that answered a named scope with an empty
    /// page while the records sat under their identities.
    #[test]
    fn a_stream_scope_is_resolved_like_a_tenant_scope() {
        let (catalog, zone_id, ledger_id) = catalog("stream-by-name");

        let resolved = canonical(
            Some(&catalog),
            Scope::Stream {
                tenant: permguard_core::identifier::Tenant::Platform,
                zone: "acme".to_owned(),
                ledger: "agent-governance".to_owned(),
                class: "data-plane".to_owned(),
                producer: "plane-a".to_owned(),
                instance: "01a0".to_owned(),
            },
        )
        .expect("a ledger the catalog holds resolves");

        assert_eq!(
            resolved,
            Scope::Stream {
                tenant: permguard_core::identifier::Tenant::Platform,
                zone: zone_id,
                ledger: ledger_id,
                class: "data-plane".to_owned(),
                producer: "plane-a".to_owned(),
                instance: "01a0".to_owned(),
            },
            "the producer half is untouched; only the tenant half is keyed by identity"
        );
    }

    /// Records outlive the catalog entry that named them, and stay readable by identity.
    ///
    /// # Why this matters more than it looks
    ///
    /// Deleting a ledger removes it from the catalog; it does not remove what this store recorded,
    /// which stays until retention takes it. That is deliberate — configuration is not evidence,
    /// and deleting the first must not destroy the second early. Resolving an identity through the
    /// catalog made the deletion do exactly that: the records were still on disk and nothing could
    /// name them any more.
    #[test]
    fn an_identity_still_reads_after_the_ledger_is_deleted_from_the_catalog() {
        let (catalog, zone_id, ledger_id) = catalog("deleted-ledger");
        catalog
            .delete_ledger(
                permguard_core::identifier::Tenant::Platform,
                &Selector::parse(&zone_id),
                &Selector::parse(&ledger_id),
            )
            .expect("the ledger is deleted");

        let resolved = canonical(
            Some(&catalog),
            Scope::Tenant {
                tenant: permguard_core::identifier::Tenant::Platform,
                zone: zone_id.clone(),
                ledger: ledger_id.clone(),
            },
        )
        .expect("evidence outlives the configuration that named it");
        assert_eq!(
            resolved,
            Scope::Tenant {
                tenant: permguard_core::identifier::Tenant::Platform,
                zone: zone_id,
                ledger: ledger_id
            }
        );

        assert!(
            matches!(
                canonical(
                    Some(&catalog),
                    Scope::Tenant {
                        tenant: permguard_core::identifier::Tenant::Platform,
                        zone: "acme".to_owned(),
                        ledger: "agent-governance".to_owned(),
                    },
                ),
                Err(ReadError::Unknown(_))
            ),
            "the name, however, no longer stands for anything: nothing is there to resolve it"
        );
    }
}

#[cfg(test)]
mod host_reads;
