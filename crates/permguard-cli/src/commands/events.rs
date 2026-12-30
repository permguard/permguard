// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! `permguard events` — read what a data plane recorded, and check it.
//!
//! # The position belongs to the caller
//!
//! The control plane keeps no cursor, so two people tailing the same ledger do not interfere, and
//! no reader can back-pressure the plane that is recording. The offset it returns is opaque,
//! signed, and bound to the scope and the filters it was issued for: an offset from one tenant
//! presented under another is refused rather than reinterpreted, and one whose filters were widened
//! after the fact starts a new read rather than quietly widening this one.
//!
//! # Why `export` finishes and `tail` does not
//!
//! An export captures the watermark of its first page and echoes it on every page after, so it
//! terminates on a ledger that is still recording — events written after it belong to a later
//! export. A tail deliberately carries no bound: it reads from `next` and idles when caught up.
//! One field, two behaviours, and no second code path.
//!
//! # What `--verify` actually checks
//!
//! Every record's digest against its inclusion path, and the path against the root its envelope
//! attests. With `--keys`, also that the envelope was signed by a key that set publishes — which is
//! what makes the answer independent of the server that served it. The report says which of the
//! two happened, because "verified" that quietly skipped the signatures is worse than no
//! verification at all.

use std::process::ExitCode;

use crate::events::{MAX_PAGES, Read, Shape, check_under, report, report_checked};
use crate::key_documents::KeyDocument;
use permguard_client::events::{self, EventLog, ReadError, ReadFilters, ReadScope, ReadWindow};
use permguard_core::identifier::{LedgerId, ZoneId};

use crate::args::{EventsAction, EventsQuery, Globals};
use crate::commands::decisions::{Failed, Recovery, Resume};
use crate::event_out::{ArchiveScope, EventArchive, EventReport, SignersReport};
use crate::failure::{EXIT_READY, Failure};
use crate::session::{open_store, render};
use crate::target::{self, Asked};
use crate::trace::Trace;

/// Runs the command.
pub fn events(globals: &Globals, action: &EventsAction) -> Result<ExitCode, Failure> {
    match action {
        EventsAction::List(query) => list(globals, query, false),
        EventsAction::Tail { query, follow } => tail(globals, query, *follow),
        EventsAction::Get { event_id, query } => get(globals, query, event_id),
        EventsAction::Signers {
            query,
            from_seq,
            until_seq,
            after,
        } => signers(globals, query, *from_seq, *until_seq, after.as_deref()),
        EventsAction::Export(query) => list(globals, query, true),
        EventsAction::Verify { file, query } => match file {
            Some(file) => verify_file(globals, query, file),
            None => verify(globals, query),
        },
    }
}

/// One page, or a whole finite snapshot.
fn list(globals: &Globals, query: &EventsQuery, everything: bool) -> Result<ExitCode, Failure> {
    let trace = Trace::new(globals.verbose);
    let (reader, scope) = connect(globals, query, &trace)?;
    let keys = key_set(globals, query)?;

    let pages = if everything { MAX_PAGES } else { 1 };
    let (read, walked) = crate::events::read(
        reader.as_ref(),
        &scope,
        window_of(query),
        everything,
        |watermark| {
            trace.say(format!(
                "exporting the snapshot at `{watermark}`; events written after it belong to a \
                 later export"
            ));
        },
    )
    .map_err(read_failure)?;
    // Stopped by this command's own bound rather than by the snapshot ending. Only an export can
    // be truncated this way: a single page was asked to read one page and did.
    let truncated = everything && walked == pages && read.more;
    let resume = read.next.clone();

    let evidence = everything.then(|| {
        (
            read.records.clone(),
            read.proof.clone(),
            read.inclusion.clone(),
        )
    });
    let checked = checked_scope(globals, query, &scope, &trace);
    let mut answer = report_checked(&scope, &checked, read, &shape_of(query), keys.as_ref());
    answer.truncated = truncated;
    let unverified = unverified(&answer);
    if let Some((records, envelopes, inclusion)) = evidence {
        // Bound by the ids the records carry, whether or not this export verified itself: an
        // archive is verified later, offline, where a name resolves to nothing, so a binding by
        // name would leave every record outside it (BUG-0112). Unresolved, it stays as typed.
        let binding = if checked == scope {
            by_ids(globals, query, &scope, &trace)
        } else {
            checked.clone()
        };
        render(
            &EventArchive {
                format: permguard_core::domains::interface::EVENTS_EXPORT_V1ALPHA1.to_owned(),
                scope_binding: archive_scope(&binding),
                summary: answer,
                records,
                envelopes,
                inclusion,
            },
            globals.output,
            &trace,
        )?;
    } else {
        render(&answer, globals.output, &trace)?;
    }

    if truncated {
        // Printed, so the work is not thrown away, and then refused, so nothing downstream reads
        // a third of a snapshot as the whole of one.
        return Err(Failure::usage(format!(
            "this export stopped after {pages} pages and the snapshot is not finished: what was \
             read is above, and `--from {resume}` continues it"
        ))
        .named(
            "validation",
            permguard_core::codes::client::EXPORT_TRUNCATED,
        ));
    }
    unverified?;

    Ok(ExitCode::from(EXIT_READY))
}

/// A read asked to verify whose records the store cannot all account for: it ran and its subject
/// did not pass, exit 2 (TC-1, owner decision of 2026-10-10).
fn unverified(answer: &crate::event_out::EventsReport) -> Result<(), Failure> {
    match &answer.verified {
        Some(verified) if !verified.holds() => Err(Failure::not_passed(
            "these events did not verify: see the report above",
            permguard_core::codes::client::EVENTS_UNVERIFIED,
        )),
        _ => Ok(()),
    }
}

/// How an event read failed, for [`Recovery`].
fn failed_of(error: &ReadError) -> Failed<'_> {
    match error {
        ReadError::Refused { code, .. }
            if code == permguard_core::codes::common::UNAUTHENTICATED =>
        {
            Failed::TokenRefused
        }
        ReadError::Refused { code, detail }
            if code == permguard_core::codes::common::UNAVAILABLE =>
        {
            Failed::Unreachable(detail)
        }
        ReadError::Unavailable(reason) => Failed::Unreachable(reason),
        _ => Failed::Other,
    }
}

/// The stream, as it arrives.
fn tail(globals: &Globals, query: &EventsQuery, follow: bool) -> Result<ExitCode, Failure> {
    let trace = Trace::new(globals.verbose);
    let (mut reader, mut scope) = connect(globals, query, &trace)?;
    let keys = key_set(globals, query)?;
    // No `until`: a tail is deliberately unbounded, which is what makes it a tail.
    let mut window = window_of(query);
    let checked = checked_scope(globals, query, &scope, &trace);
    // A control plane announcing `tail-wait` holds a caught-up read until the next event; another
    // is polled (iteration 04).
    let waits = follow && reader.waits();
    let mut recovery = Recovery::new();

    loop {
        let asked = std::time::Instant::now();
        let page = match reader.read(&scope, &window) {
            Ok(page) => {
                recovery.read();
                page
            }
            Err(error) => match recovery.after(globals, follow, failed_of(&error)) {
                Some(Resume::Reconnect) => {
                    (reader, scope) = connect(globals, query, &trace)?;
                    continue;
                }
                Some(Resume::Wait(pause)) => {
                    std::thread::sleep(pause);
                    continue;
                }
                None => return Err(read_failure(error)),
            },
        };
        let more = page.more;
        crate::commands::decisions::idle_after_an_early_answer(
            window.wait_ms,
            asked,
            page.records.is_empty() && !more,
        );
        window.from = Some(page.next.clone());
        if !page.records.is_empty() {
            let mut read = Read::default();
            read.absorb(page, &mut ReadWindow::default());
            let answer = report_checked(&scope, &checked, read, &shape_of(query), keys.as_ref());
            render(&answer, globals.output, &trace)?;
            // A followed tail stops at the first page that does not verify: what follows a
            // record the store cannot account for is not read as if it were.
            unverified(&answer)?;
        }
        if !follow {
            break;
        }
        window.wait_ms = 0;
        if !more {
            if waits {
                window.wait_ms = crate::commands::decisions::TAIL_WAIT_MS;
            } else {
                // Idle rather than busy: a tail that spins costs the control plane more than the
                // events do.
                std::thread::sleep(std::time::Duration::from_secs(1));
            }
        }
    }

    Ok(ExitCode::from(EXIT_READY))
}

/// One occurrence, by the identifier its caller stated.
fn get(globals: &Globals, query: &EventsQuery, event_id: &str) -> Result<ExitCode, Failure> {
    let trace = Trace::new(globals.verbose);
    let (reader, scope) = connect(globals, query, &trace)?;
    let (tenant, zone, ledger) = ledger_of(&scope);

    match reader
        .get(tenant, &zone, &ledger, event_id)
        .map_err(read_failure)?
    {
        Some(record) => {
            render(&EventReport { record }, globals.output, &trace)?;

            Ok(ExitCode::from(EXIT_READY))
        }
        None => Err(Failure::usage(format!(
            "no event in `{tenant}/{zone}/{ledger}` carries the identifier `{event_id}`"
        ))
        .named("not_found", permguard_core::codes::stream::EVENT_NOT_FOUND)),
    }
}

/// Which key signed which stretch of each producer stream, public keys included.
fn signers(
    globals: &Globals,
    query: &EventsQuery,
    from_seq: Option<u64>,
    until_seq: Option<u64>,
    after: Option<&str>,
) -> Result<ExitCode, Failure> {
    let trace = Trace::new(globals.verbose);
    let (reader, scope) = connect(globals, query, &trace)?;
    let (tenant, zone, ledger) = ledger_of(&scope);
    let after = after
        .map(|held| {
            permguard_stream::StreamPosition::parse(held)
                .map(permguard_stream::StreamPosition::into_tuple)
                .map_err(|_| {
                    Failure::usage(
                        "`--after` is the complete cursor a truncated page returned: \
                         `class/producer/instance`",
                    )
                })
        })
        .transpose()?;
    let ask = permguard_client::events::SignersAsk {
        from_seq: from_seq.unwrap_or(0),
        until_seq: until_seq.unwrap_or(0),
        producer_class: query.producer_class.clone(),
        producer: query.producer.clone(),
        instance: query.instance.clone(),
        after,
    };

    let document = reader
        .signers(tenant, &zone, &ledger, &ask)
        .map_err(read_failure)?;
    render(
        &SignersReport {
            scope: format!("{tenant}/{zone}/{ledger}"),
            document,
        },
        globals.output,
        &trace,
    )?;

    Ok(ExitCode::from(EXIT_READY))
}

/// Walks a finite snapshot and checks everything it can.
fn verify(globals: &Globals, query: &EventsQuery) -> Result<ExitCode, Failure> {
    let trace = Trace::new(globals.verbose);
    let keys = verification_keys(globals, query)?;
    let (reader, scope) = connect(globals, query, &trace)?;

    let mut read = Read::default();
    let mut window = window_of(query);
    // Proofs are the point of this command, whatever the flag said.
    window.proof = true;
    let mut walked = 0;
    for page_number in 0..MAX_PAGES {
        let page = reader.read(&scope, &window).map_err(read_failure)?;
        if page_number == 0 {
            window.until = Some(page.high_watermark.clone());
        }
        read.absorb(page, &mut window);
        walked = page_number + 1;
        if !read.more {
            break;
        }
    }
    // A verification that did not reach the end of its own snapshot has verified a prefix. Saying
    // "it holds" about that is the same lie as a truncated export reporting success.
    let truncated = walked == MAX_PAGES && read.more;
    let resume = read.next.clone();

    // The records carry ids, so they are checked against the ids the names resolve to (BUG-0132).
    let resolved = by_ids(globals, query, &scope, &trace);
    let checked = check_under(&resolved, &read, Some(&keys));
    let holds = checked.holds();
    let mut report = report_checked(&scope, &resolved, read, &shape_of(query), Some(&keys));
    report.truncated = truncated;
    report.verified = Some(checked);
    render(&report, globals.output, &trace)?;

    if truncated {
        return Err(Failure::usage(format!(
            "this verification stopped after {MAX_PAGES} pages and did not reach the end of the \
             snapshot: what was checked is above, and `--from {resume}` continues it"
        ))
        .named(
            "validation",
            permguard_core::codes::client::EXPORT_TRUNCATED,
        ));
    }

    // A verification that failed is a failed command: a script that ran this and looked only at
    // the exit status must not be told everything is fine.
    if !holds {
        // A verification that ran and did not pass: exit 2 (TC-1, owner decision).
        return Err(Failure::not_passed(
            "this store cannot account for every record it returned: see the report above",
            permguard_core::codes::client::EVENTS_UNVERIFIED,
        ));
    }

    Ok(ExitCode::from(EXIT_READY))
}

/// Checks an export without asking the server that supplied it another question.
fn verify_file(globals: &Globals, query: &EventsQuery, file: &str) -> Result<ExitCode, Failure> {
    let trace = Trace::new(globals.verbose);
    let named = crate::session::rooted(globals, file);
    trace.say(format!(
        "verifying the event archive at {} without contacting a server",
        named.display()
    ));
    let text = std::fs::read_to_string(&named).map_err(|error| {
        Failure::usage(format!("reading {}: {error}", named.display())).named(
            "validation",
            permguard_core::codes::client::EVENT_EXPORT_UNREADABLE,
        )
    })?;
    // The declared format read first, in time linear in the file (BUG-0145).
    let archive: EventArchive = crate::export_file::read(
        &text,
        permguard_core::domains::interface::EVENTS_EXPORT_V1ALPHA1,
    )
    .map_err(|refused| match refused {
        crate::export_file::Refused::Format(declared) => Failure::usage(format!(
            "{} declares export format `{declared}`; this CLI verifies \
             `permguard.events.export.v1alpha1`",
            named.display(),
        ))
        .named(
            "validation",
            permguard_core::codes::client::EVENT_EXPORT_TYPE_UNSUPPORTED,
        ),
        crate::export_file::Refused::Malformed(error) => Failure::usage(format!(
            "{} is not a Permguard event export: {error}",
            named.display()
        ))
        .named(
            "validation",
            permguard_core::codes::client::EVENT_EXPORT_MALFORMED,
        ),
    })?;
    let scope = read_scope(&archive.scope_binding)?;
    let keys = verification_keys(globals, query)?;
    let read = Read {
        members: Default::default(),
        records: archive.records,
        proof: archive.envelopes,
        inclusion: archive.inclusion,
        next: archive.summary.next,
        oldest_available: archive.summary.oldest_available,
        high_watermark: archive.summary.high_watermark,
        more: archive.summary.more,
        examined: archive.summary.coverage.examined,
        scan_bounded: archive.summary.coverage.scan_bounded,
    };
    let checked = check_under(&scope, &read, Some(&keys));
    let holds = checked.holds();
    let mut answer = report(&scope, read, &shape_of(query), Some(&keys));
    answer.truncated = archive.summary.truncated;
    answer.verified = Some(checked);
    render(&answer, globals.output, &trace)?;
    if answer.truncated {
        return Err(Failure::usage(
            "the file is a truncated export, so it cannot establish a complete snapshot",
        )
        .named(
            "validation",
            permguard_core::codes::client::EVENT_EXPORT_TRUNCATED,
        ));
    }
    if !holds {
        return Err(Failure::not_passed(
            "this export cannot account for every record it contains: see the report above",
            permguard_core::codes::client::EVENTS_UNVERIFIED,
        ));
    }

    Ok(ExitCode::from(EXIT_READY))
}

/// What the report states besides its lines, as the arguments say.
fn shape_of(query: &EventsQuery) -> Shape {
    Shape {
        verify: query.verify,
        by_type: !query.event_types.is_empty(),
    }
}

/// The window a query asks for.
fn window_of(query: &EventsQuery) -> ReadWindow {
    ReadWindow {
        from: query.from.clone(),
        until: None,
        limit_records: query.limit,
        limit_bytes: query.limit_bytes.unwrap_or_default(),
        proof: query.verify,
        wait_ms: 0,
        filters: ReadFilters {
            event_types: query.event_types.clone(),
            producer: None,
            instance: None,
            profile: query.profile.clone(),
            policy_partition: query.policy_partition.clone(),
            kind: query.kind.clone(),
            event_id: None,
            since: query.since.clone(),
            until_time: query.until.clone(),
            history: query.history.clone(),
        },
    }
}

/// The reader, and what it is reading.
fn connect(
    globals: &Globals,
    query: &EventsQuery,
    trace: &Trace,
) -> Result<(Box<dyn EventLog>, ReadScope), Failure> {
    let store = open_store(globals, trace)?;
    let target = target::resolve(
        crate::target::Plane::Control,
        &Asked {
            tenant: query.tenant.clone(),
            zone: query.zone.clone(),
            ledger: query.ledger.clone(),
            ignore_workspace: query.ignore_workspace,
        },
        globals,
        &store,
        trace,
    )?;
    // Both, always: an event lives in one ledger, and a producer stream is named *inside* one
    // rather than beside it — the same producer may record for several tenants.
    let (Some(zone), Some(ledger)) = (target.zone.clone(), target.ledger.clone()) else {
        return Err(Failure::usage(
            "which events? name a zone and a ledger (--zone/--ledger), or stand in a workspace",
        ));
    };
    let tenant = target.tenant;
    trace.say(format!(
        "reading {tenant}/{zone}/{ledger} from {}",
        target.endpoint
    ));

    let reader = events::client(
        &target.endpoint,
        &target::plane_tls(globals, &store, trace, &target.identifier)?,
        crate::narrator::for_run(globals.verbose),
    )
    .map_err(Failure::usage)?;

    // A producer stream is named outright; anything else is one tenant's records.
    let scope = match (&query.producer, &query.instance) {
        (Some(producer), Some(instance)) => ReadScope::Stream {
            tenant,
            zone,
            ledger,
            class: query
                .producer_class
                .clone()
                .unwrap_or_else(|| permguard_events::PRODUCER_CLASS_DATA_PLANE.to_owned()),
            producer: producer.clone(),
            instance: instance.clone(),
        },
        _ => ReadScope::Tenant {
            tenant,
            zone,
            ledger,
        },
    };

    Ok((reader, scope))
}

/// The tenant, the zone and the ledger a scope reads: a producer stream lives inside a ledger.
fn ledger_of(scope: &ReadScope) -> (permguard_core::identifier::Tenant, String, String) {
    match scope {
        ReadScope::Tenant {
            tenant,
            zone,
            ledger,
        }
        | ReadScope::Stream {
            tenant,
            zone,
            ledger,
            ..
        } => (*tenant, zone.clone(), ledger.clone()),
    }
}

/// The scope a read is verified against: resolved to ids when the read is verified, as it is,
/// with no catalog call, when it is not.
fn checked_scope(
    globals: &Globals,
    query: &EventsQuery,
    scope: &ReadScope,
    trace: &Trace,
) -> ReadScope {
    if shape_of(query).verify {
        by_ids(globals, query, scope, trace)
    } else {
        scope.clone()
    }
}

/// `scope` with the zone and ledger ids its names resolve to: the ids a workspace tracks, or the
/// catalog's answer for the names (BUG-0132, DEC-0005: the id is the identity). Records carry
/// ids, so a scope read by names is checked against them. When neither resolves them, as for a
/// caller the catalog does not answer, the scope is left as it was typed, and a scope given by ids
/// is checked as it always was.
fn by_ids(globals: &Globals, query: &EventsQuery, scope: &ReadScope, trace: &Trace) -> ReadScope {
    let resolved = || -> Option<(ZoneId, LedgerId)> {
        let store = open_store(globals, trace).ok()?;
        let target = target::resolve(
            crate::target::Plane::Control,
            &Asked {
                tenant: query.tenant.clone(),
                zone: query.zone.clone(),
                ledger: query.ledger.clone(),
                ignore_workspace: query.ignore_workspace,
            },
            globals,
            &store,
            trace,
        )
        .ok()?;
        if let Some(ids) = target.ids {
            return Some(ids);
        }
        let (zone, ledger) = (target.zone?, target.ledger?);
        let catalog = permguard_client::catalog::client(
            &target.endpoint,
            &target::plane_tls(globals, &store, trace, &target.identifier).ok()?,
            crate::narrator::for_run(globals.verbose),
            Some(&target.tenant.to_string()),
        )
        .ok()?;
        let held = catalog.get_ledger(&zone, &ledger).ok()?.ledger;
        trace.say(format!(
            "{zone}/{ledger} is zone {} ledger {}",
            held.zone_id, held.id
        ));
        Some((held.zone_id, held.id))
    };
    let Some((zone_id, ledger_id)) = resolved() else {
        return scope.clone();
    };
    match scope.clone() {
        ReadScope::Tenant { tenant, .. } => ReadScope::Tenant {
            tenant,
            zone: zone_id.to_string(),
            ledger: ledger_id.to_string(),
        },
        ReadScope::Stream {
            tenant,
            class,
            producer,
            instance,
            ..
        } => ReadScope::Stream {
            tenant,
            zone: zone_id.to_string(),
            ledger: ledger_id.to_string(),
            class,
            producer,
            instance,
        },
    }
}

fn archive_scope(scope: &ReadScope) -> ArchiveScope {
    match scope {
        ReadScope::Tenant {
            tenant,
            zone,
            ledger,
        } => ArchiveScope::Tenant {
            tenant: tenant.to_string(),
            zone: zone.clone(),
            ledger: ledger.clone(),
        },
        ReadScope::Stream {
            tenant,
            zone,
            ledger,
            class,
            producer,
            instance,
        } => ArchiveScope::Stream {
            tenant: tenant.to_string(),
            zone: zone.clone(),
            ledger: ledger.clone(),
            producer_class: class.clone(),
            producer: producer.clone(),
            instance: instance.clone(),
        },
    }
}

/// The read scope an archive's records were bound to: refused when the tenant it names is none.
fn read_scope(scope: &ArchiveScope) -> Result<ReadScope, Failure> {
    let tenant_of = |named: &str| {
        permguard_core::identifier::Tenant::parse(named).ok_or_else(|| {
            Failure::usage(format!(
                "the archive is bound to the tenant `{named}`, which is not a tenant"
            ))
        })
    };
    Ok(match scope {
        ArchiveScope::Tenant {
            tenant,
            zone,
            ledger,
        } => ReadScope::Tenant {
            tenant: tenant_of(tenant)?,
            zone: zone.clone(),
            ledger: ledger.clone(),
        },
        ArchiveScope::Stream {
            tenant,
            zone,
            ledger,
            producer_class,
            producer,
            instance,
        } => ReadScope::Stream {
            tenant: tenant_of(tenant)?,
            zone: zone.clone(),
            ledger: ledger.clone(),
            class: producer_class.clone(),
            producer: producer.clone(),
            instance: instance.clone(),
        },
    })
}

/// The producers' keys, when `--keys` named any (BUG-0038, BUG-0165): every file together.
fn key_set(globals: &Globals, query: &EventsQuery) -> Result<Option<KeyDocument>, Failure> {
    crate::key_documents::read(globals, &query.keys)
}

/// The trust anchor an independent verification requires.
fn verification_keys(globals: &Globals, query: &EventsQuery) -> Result<KeyDocument, Failure> {
    key_set(globals, query)?.ok_or_else(|| {
        Failure::usage(
            "independent event verification requires the producer's JWKS: pass `--keys <FILE>`"
                .to_owned(),
        )
        .named(
            "validation",
            permguard_core::codes::client::EVENT_KEYS_REQUIRED,
        )
    })
}

/// Turns a read refusal into the answer a person can act on.
fn read_failure(error: ReadError) -> Failure {
    match error {
        // The one refusal a consumer must act on rather than retry: it lost records, and it is
        // being told where the remaining ones begin.
        ReadError::Expired {
            oldest,
            oldest_sequence,
            requested_sequence,
        } => Failure::usage(format!(
            "this offset stands at {requested_sequence} and the oldest still held is \
             {oldest_sequence}: the {} events in between left on the retention schedule. Resume \
             from `{oldest}`, and record the gap — this is retention working, not the store being \
             broken",
            oldest_sequence.saturating_sub(requested_sequence)
        ))
        .named("not_found", permguard_core::codes::stream::OFFSET_EXPIRED),
        // The path is not served at all — not a refusal of what was asked, but a plane that has
        // no event store to ask. Two things look exactly like this from here, and the message
        // names both: the deployment did not opt in, or the plane predates the API.
        ReadError::Refused { code, detail }
            if code == permguard_core::codes::common::ROUTE_UNKNOWN =>
        {
            Failure::usage(format!(
                "{detail}. The event store is served only where the control plane has both \
             `controlPlane.events.enabled` and `experimental.dogwood.enabled` set — a plane \
             with either off answers this path with nothing, and so does a plane older than \
             this CLI"
            ))
            .named("not_found", code)
        }
        ReadError::Refused { code, detail } => Failure::usage(detail).named("validation", code),
        ReadError::Unavailable(detail) => Failure::unavailable(detail).named(
            "unavailable",
            permguard_core::codes::client::EVENT_STORE_UNREACHABLE,
        ),
    }
}

#[cfg(test)]
mod host_verify {
    //! WP-6.2b (owner decision of 2026-10-19): a page holding records of a Host's stream is
    //! verified through the `host-batch-v1` entry its engine sealed.

    #![allow(clippy::expect_used, clippy::unwrap_used)]

    use serde_json::{Value, json};

    use super::super::host_proof::testing::{Key, sealed};
    use super::*;
    use crate::events::check;
    use permguard_core::identifier::HostId;
    use permguard_events::record;

    const ZONE: &str = "acme";
    const LEDGER: &str = "main";

    /// Two valid events of the run `[7; 16]` of the Host `[1; 16]`, chained.
    fn records() -> Vec<Value> {
        let producer = permguard_events::Producer {
            class: permguard_events::PRODUCER_CLASS_DATA_PLANE.to_owned(),
            id: "01".repeat(16),
            instance: "07".repeat(16),
        };
        let mut prev = permguard_events::GENESIS.to_owned();
        (1..=2)
            .map(|seq| {
                let event = json!({
                    "event_id": format!("e-{seq}"),
                    "kind": "response",
                    "action": "Drupe::Action::Login",
                    "principal": "Drupe::OAuthUser::\"alice\"",
                    "resource": "Drupe::Gateway::\"gw1\"",
                    "occurred_at": "2026-10-19T10:00:00Z",
                });
                let record = record::Record {
                    v: 1,
                    record_type: permguard_events::RECORD_TYPE.to_owned(),
                    stream: permguard_events::Stream::new(producer.clone(), ZONE, LEDGER),
                    seq,
                    prev: prev.clone(),
                    event_type: permguard_languages::event::EVENT_TYPE.to_owned(),
                    event_id: format!("e-{seq}"),
                    source: Some("anonymous".to_owned()),
                    token_status: None,
                    occurrence_digest: permguard_events::occurrence_digest_of(&event)
                        .expect("a digest"),
                    kind: "response".to_owned(),
                    profile: "temporal".to_owned(),
                    policy_partitions: vec!["governance".to_owned()],
                    commit: "sha256:commit".to_owned(),
                    history_key: None,
                    occurred_at: "2026-10-19T10:00:00Z".to_owned(),
                    observed_at: "2026-10-19T10:00:01Z".to_owned(),
                    event,
                }
                .to_value()
                .expect("a record");
                prev = permguard_events::digest_of(&record).expect("a digest");
                record
            })
            .collect()
    }

    /// The page a tenant read answers: the records, the Host entry and one path per record.
    fn page(key: &Key) -> Read {
        let records = records();
        let bytes: Vec<Vec<u8>> = records
            .iter()
            .map(|record| permguard_stream::jcs::canonicalize(record).expect("canonical"))
            .collect();
        let leaves: Vec<String> = records
            .iter()
            .map(|record| permguard_events::digest_of(record).expect("a digest"))
            .collect();
        let root = permguard_stream::merkle::root(&leaves).expect("a root");
        let entry = sealed(
            key,
            permguard_core::domains::protected::EVENT_BATCH,
            permguard_core::domains::digest::EVENT_RECORD,
            HostId::from_bytes([0x01; 16]),
            &"07".repeat(16),
            1,
            &bytes,
        );
        Read {
            members: Default::default(),
            inclusion: (0..2)
                .map(|at| {
                    json!({
                        "seq": at + 1,
                        "leaf": leaves[at],
                        "root": root,
                        "path": permguard_stream::merkle::path(&leaves, at).expect("a path"),
                    })
                })
                .collect(),
            records,
            proof: vec![entry],
            next: String::new(),
            oldest_available: String::new(),
            high_watermark: String::new(),
            more: false,
            examined: 2,
            scan_bounded: false,
        }
    }

    fn tenant() -> ReadScope {
        ReadScope::Tenant {
            tenant: permguard_core::identifier::Tenant::Platform,
            zone: ZONE.to_owned(),
            ledger: LEDGER.to_owned(),
        }
    }

    #[test]
    fn host_records_are_included_under_the_key_that_sealed_their_batch() {
        let key = Key::new("k1");
        let verified = check(&tenant(), &page(&key), Some(&[key.jwk()]));
        assert_eq!((verified.included, verified.not_included), (2, 0));
        assert_eq!((verified.signatures, verified.signatures_failed), (1, 0));

        // Under another key nothing is attributed, and so nothing included.
        let other = Key::new("k1");
        let refused = check(&tenant(), &page(&key), Some(&[other.jwk()]));
        assert_eq!((refused.included, refused.not_included), (0, 2));
        assert_eq!(refused.signatures_failed, 1);

        // A record the batch does not name is not included by its root.
        let mut moved = page(&key);
        moved.records[1]["stream"]["producer"]["instance"] = json!("08".repeat(16));
        let partly = check(&tenant(), &moved, Some(&[key.jwk()]));
        assert_eq!(partly.included, 1);
    }

    /// BUG-0132: records carry the ids of their zone and ledger, so a scope read by names checks
    /// nothing until it is resolved to them; resolved, the same page is wholly included.
    #[test]
    fn a_scope_read_by_names_is_checked_against_the_ids_it_resolves_to() {
        let key = Key::new("k1");
        let named = ReadScope::Tenant {
            tenant: permguard_core::identifier::Tenant::Platform,
            zone: "acme-by-name".to_owned(),
            ledger: "gov1".to_owned(),
        };
        let unresolved = check(&named, &page(&key), Some(&[key.jwk()]));
        assert_eq!((unresolved.included, unresolved.not_included), (0, 2));
        let resolved = check(&tenant(), &page(&key), Some(&[key.jwk()]));
        assert_eq!((resolved.included, resolved.not_included), (2, 0));
    }

    #[test]
    fn a_host_batch_includes_only_records_whose_paths_reach_its_own_root() {
        let key = Key::new("k1");
        let mut read = page(&key);
        // The same run and range, sealed over other records: the page's paths reach a root no
        // signed batch names.
        let mut others = records();
        others[0]["event_id"] = json!("e-other");
        let bytes: Vec<Vec<u8>> = others
            .iter()
            .map(|record| permguard_stream::jcs::canonicalize(record).expect("canonical"))
            .collect();
        read.proof = vec![sealed(
            &key,
            permguard_core::domains::protected::EVENT_BATCH,
            permguard_core::domains::digest::EVENT_RECORD,
            HostId::from_bytes([0x01; 16]),
            &"07".repeat(16),
            1,
            &bytes,
        )];
        let verified = check(&tenant(), &read, Some(&[key.jwk()]));
        assert_eq!(verified.signatures, 1, "the batch itself is genuine");
        assert_eq!((verified.included, verified.not_included), (0, 2));
    }

    /// BUG-0112: the batch an engine seals names its producer as UUID text, the records as 32
    /// hex digits: the records are included all the same, on a tenant read and on a run.
    #[test]
    fn host_records_are_included_whichever_spelling_the_producer_takes() {
        let key = Key::new("k1");
        let mut read = page(&key);
        let bytes: Vec<Vec<u8>> = read
            .records
            .iter()
            .map(|record| permguard_stream::jcs::canonicalize(record).expect("canonical"))
            .collect();
        read.proof = vec![sealed(
            &key,
            permguard_core::domains::protected::EVENT_BATCH,
            permguard_core::domains::digest::EVENT_RECORD,
            HostId::from_bytes([0x01; 16]),
            &"07".repeat(16),
            1,
            &bytes,
        )];
        let verified = check(&tenant(), &read, Some(&[key.jwk()]));
        assert_eq!((verified.included, verified.not_included), (2, 0));
        let run = ReadScope::Stream {
            tenant: permguard_core::identifier::Tenant::Platform,
            zone: ZONE.to_owned(),
            ledger: LEDGER.to_owned(),
            class: permguard_events::PRODUCER_CLASS_DATA_PLANE.to_owned(),
            producer: "01".repeat(16),
            instance: "07".repeat(16),
        };
        let verified = check(&run, &read, Some(&[key.jwk()]));
        assert_eq!(verified.chain, Some(true), "{:?}", verified.chain_detail);
        assert_eq!(verified.included, 2);
    }

    /// `records`, carried into the run `run` as releases 0.1.34 to 0.1.39 wrote a copy: its run,
    /// sequence and predecessor those of the new place, nothing naming the original.
    fn carried_into(records: &[Value], run: &str) -> Vec<Value> {
        let mut prev = permguard_events::GENESIS.to_owned();
        records
            .iter()
            .enumerate()
            .map(|(at, record)| {
                let mut copy = record.clone();
                copy["stream"]["producer"]["instance"] = json!(run);
                copy["seq"] = json!(at as u64 + 1);
                copy["prev"] = json!(prev.clone());
                prev = permguard_events::digest_of(&copy).expect("a digest");
                copy
            })
            .collect()
    }

    /// The read of each run's records with its Host entry and one path per record, in order.
    fn proven(key: &Key, runs: &[(&str, Vec<Value>)]) -> Read {
        let mut read = page(key);
        (read.records, read.proof, read.inclusion) = (Vec::new(), Vec::new(), Vec::new());
        for (run, held) in runs {
            let bytes: Vec<Vec<u8>> = held
                .iter()
                .map(|record| permguard_stream::jcs::canonicalize(record).expect("canonical"))
                .collect();
            let leaves: Vec<String> = held
                .iter()
                .map(|record| permguard_events::digest_of(record).expect("a digest"))
                .collect();
            let root = permguard_stream::merkle::root(&leaves).expect("a root");
            read.proof.push(sealed(
                key,
                permguard_core::domains::protected::EVENT_BATCH,
                permguard_core::domains::digest::EVENT_RECORD,
                HostId::from_bytes([0x01; 16]),
                run,
                1,
                &bytes,
            ));
            read.inclusion.extend((0..held.len()).map(|at| {
                json!({
                    "seq": at + 1,
                    "leaf": leaves[at],
                    "root": root,
                    "path": permguard_stream::merkle::path(&leaves, at).expect("a path"),
                })
            }));
            read.records.extend(held.iter().cloned());
        }
        read
    }

    /// BUG-0408: an event carried into another run before copies named their original is held
    /// twice; the verification names each with both places, keeps every record, and still holds.
    #[test]
    fn an_event_carried_without_its_original_named_is_reported_and_both_are_kept() {
        let key = Key::new("k1");
        let (original, copy) = ("07".repeat(16), "08".repeat(16));
        let read = proven(
            &key,
            &[
                (original.as_str(), records()),
                (copy.as_str(), carried_into(&records(), &copy)),
            ],
        );
        let verified = check(&tenant(), &read, Some(&[key.jwk()]));
        assert_eq!((verified.included, verified.not_included), (4, 0));
        assert!(verified.holds(), "a duplicate is no failure");
        assert_eq!(verified.duplicated.len(), 2, "{:?}", verified.duplicated);
        let host = "01".repeat(16);
        for (said, seq) in verified.duplicated.iter().zip(1..) {
            assert!(
                said.starts_with(&format!("event `e-{seq}` is held at 2 places")),
                "{said}"
            );
            assert!(
                said.contains(&format!(
                    "`{host}/{original}` seq {seq}, `{host}/{copy}` seq {seq}"
                )),
                "{said}"
            );
        }
    }

    /// BUG-0408: two events under one `event_id` that differ in anything but their place are two
    /// recordings: both kept, neither reported.
    #[test]
    fn two_events_alike_but_not_identical_are_both_kept_and_not_reported() {
        let key = Key::new("k1");
        let (first, second) = ("07".repeat(16), "08".repeat(16));
        let mut again = records();
        for record in &mut again {
            record["observed_at"] = json!("2026-10-19T10:00:02Z");
        }
        let read = proven(
            &key,
            &[
                (first.as_str(), records()),
                (second.as_str(), carried_into(&again, &second)),
            ],
        );
        let verified = check(&tenant(), &read, Some(&[key.jwk()]));
        assert_eq!((verified.included, verified.not_included), (4, 0));
        assert!(verified.duplicated.is_empty(), "{:?}", verified.duplicated);
    }

    #[test]
    fn a_host_run_read_as_a_stream_verifies_its_chain() {
        let key = Key::new("k1");
        let scope = ReadScope::Stream {
            tenant: permguard_core::identifier::Tenant::Platform,
            zone: ZONE.to_owned(),
            ledger: LEDGER.to_owned(),
            class: permguard_events::PRODUCER_CLASS_DATA_PLANE.to_owned(),
            producer: "01".repeat(16),
            instance: "07".repeat(16),
        };
        let verified = check(&scope, &page(&key), Some(&[key.jwk()]));
        assert_eq!(verified.chain, Some(true), "{:?}", verified.chain_detail);
        assert_eq!(verified.included, 2);
    }
}
