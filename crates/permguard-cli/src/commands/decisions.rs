// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! `permguard decisions` — read what a data plane recorded.
//!
//! # The position belongs to the caller
//!
//! The control plane keeps no cursor, so two people tailing the same ledger do
//! not interfere, and no reader can back-pressure the plane that is deciding.
//! The offset it returns is opaque and bound to the scope that issued it: an
//! offset from one tenant presented under another is refused rather than
//! reinterpreted.
//!
//! # What `--verify` actually checks
//!
//! Without a key set: that the records are a contiguous, unaltered chain,
//! which is what the records alone can prove. With `--keys`: also that the
//! batches were signed by a key that set publishes — which is what makes the
//! answer independent of the server that served it. The report says which of
//! the two happened, because "verified" that quietly skipped the signatures is
//! worse than no verification at all.

use std::process::ExitCode;

use crate::decisions::{Filter, MAX_PAGES, Page, report, verify_under};
use crate::key_documents::KeyDocument;
use permguard_client::decisions::{self, DecisionLog, ReadError, ReadScope, ReadWindow};
use permguard_core::Jwk;
use permguard_decisions::envelope::Signed;
use serde_json::Value;

use crate::args::{DecisionsAction, DecisionsQuery, Globals, SignersQuery};
use crate::decision_out::{
    DecisionArchive, DecisionArchiveScope, DecisionArchiveSummary, DecisionReport,
    DecisionSignersReport, DecisionsReport,
};
use crate::failure::{EXIT_READY, Failure};
use crate::session::{open_store, render};
use crate::target::{self, Asked};
use crate::trace::Trace;

/// Runs the command.
pub fn decisions(globals: &Globals, action: &DecisionsAction) -> Result<ExitCode, Failure> {
    match action {
        DecisionsAction::List(query) => list(globals, query, false),
        DecisionsAction::Tail { query, follow } => tail(globals, query, *follow),
        DecisionsAction::Get { id, query } => {
            not_taken("decisions get", query)?;
            get(globals, query, id)
        }
        DecisionsAction::Signers {
            query,
            from_seq,
            until_seq,
        } => signers(globals, query, *from_seq, *until_seq),
        DecisionsAction::Export(query) => list(globals, query, true),
        DecisionsAction::Verify { file, keys } => verify_file(globals, file, keys),
    }
}

/// Refuses what `command` shares with `decisions list` and does not apply (BUG-0243, DEC-0006):
/// a `--verify` that verifies nothing, a `--keys` never read, a `--decision` or `--since` that
/// filters nothing would each report a check that was never made.
fn not_taken(command: &str, query: &DecisionsQuery) -> Result<(), Failure> {
    let mut given = Vec::new();
    if query.verify {
        given.push("--verify");
    }
    if !query.keys.is_empty() {
        given.push("--keys");
    }
    if query.decision.is_some() {
        given.push("--decision");
    }
    if query.since.is_some() {
        given.push("--since");
    }
    if given.is_empty() {
        return Ok(());
    }
    Err(Failure::usage(format!(
        "`{command}` does not take {}: it reads what it names as it is; `decisions list` and \
         `decisions export` filter and verify",
        given.join(", ")
    )))
}

/// One page, or a whole finite snapshot.
///
/// # Why an export captures a bound
///
/// An export that stopped when the stream was empty would never stop on a busy ledger: records
/// keep arriving and `more` keeps being true. So the first page's watermark becomes this export's
/// fixed end, echoed on every page after it, and records that arrive later belong to a later
/// export. That is one field, and it is the difference between a command that finishes and one
/// that cannot be put in a script.
fn list(globals: &Globals, query: &DecisionsQuery, everything: bool) -> Result<ExitCode, Failure> {
    let trace = Trace::new(globals.verbose);
    // An archive is the whole snapshot of its scope, records, envelopes and proofs, so that
    // `decisions verify --file` can check it as signed: one with records left out would not
    // verify, and one that kept them would not say what was asked. So a filter is refused there,
    // never accepted and ignored (BUG-0144); the terminal report applies it.
    if everything && globals.output != crate::output::OutputFormat::Terminal {
        let filters: Vec<&str> = [
            query.since.is_some().then_some("--since"),
            query.decision.is_some().then_some("--decision"),
        ]
        .into_iter()
        .flatten()
        .collect();
        if !filters.is_empty() {
            return Err(Failure::usage(format!(
                "`decisions export -o {}` writes the whole snapshot of its scope, which \
                 `decisions verify --file` checks as signed, and does not take {}: filter with \
                 `decisions list`, or read the archive and filter its records",
                match globals.output {
                    crate::output::OutputFormat::Yaml => "yaml",
                    _ => "json",
                },
                filters.join(" or ")
            )));
        }
    }
    let (reader, scope) = connect(globals, query, &trace)?;
    let keys = key_set(globals, query)?;

    let read = crate::decisions::read(
        reader.as_ref(),
        &scope,
        query.from.clone(),
        query.limit,
        proofs_asked(query, everything),
        everything,
        |watermark| {
            trace.say(format!(
                "exporting the snapshot at `{watermark}`; records written after it belong to a \
                 later export"
            ));
        },
    )
    .map_err(read_failure)?;
    let (read, walked) = (read.page, read.walked);

    let truncated = export_truncated(everything, walked, read.more);
    let evidence = everything.then(|| {
        (
            read.records.clone(),
            read.proof.clone(),
            read.inclusion.clone(),
            DecisionArchiveSummary {
                next: read.next.clone(),
                more: read.more,
                truncated,
            },
        )
    });
    let report = report(&scope, read, &filter_of(query), keys.as_ref());
    match evidence {
        Some((records, envelopes, inclusion, summary)) => {
            let unverified_report = unverified(&report);
            render(
                &DecisionArchive {
                    format: permguard_core::domains::interface::DECISIONS_EXPORT_V1.to_owned(),
                    scope_binding: archive_scope(&scope),
                    summary,
                    records,
                    envelopes,
                    inclusion,
                    report: Some(report),
                },
                globals.output,
                &trace,
            )?;
            if truncated {
                // Printed, so the work is not thrown away, and then refused, so nothing downstream
                // reads part of a snapshot as the whole of one.
                return Err(Failure::usage(format!(
                    "this export stopped after {MAX_PAGES} pages and the snapshot is not \
                     finished: what was read is above"
                ))
                .named(
                    "validation",
                    permguard_core::codes::client::EXPORT_TRUNCATED,
                ));
            }
            unverified_report?;
        }
        None => {
            render(&report, globals.output, &trace)?;
            unverified(&report)?;
        }
    }

    Ok(ExitCode::from(EXIT_READY))
}

/// What a report keeps and checks, as the arguments say.
fn filter_of(query: &DecisionsQuery) -> Filter {
    Filter {
        since: query.since.clone(),
        decision: query.decision.map(Into::into),
        verify: query.verify,
    }
}

/// Whether a read asks for envelopes and paths: an export always, being an offline-verifiable
/// archive whatever `--verify` says (WP-6.3b); a list when it verifies.
fn proofs_asked(query: &DecisionsQuery, everything: bool) -> bool {
    query.verify || everything
}

/// Whether an export stopped at this command's own page bound rather than at its snapshot's end.
fn export_truncated(everything: bool, walked: usize, more: bool) -> bool {
    everything && walked == MAX_PAGES && more
}

/// A Host id or run as the records print it: UUID text loses its hyphens and its case, so
/// `--pdp` takes the id either way (BUG-0113). Anything else, a legacy stream's own name
/// included, is kept as given.
fn as_records_print(id: &str) -> String {
    let uuid = id.len() == 36
        && id.char_indices().all(|(at, character)| match at {
            8 | 13 | 18 | 23 => character == '-',
            _ => character.is_ascii_hexdigit(),
        });
    if uuid {
        id.replace('-', "").to_ascii_lowercase()
    } else {
        id.to_owned()
    }
}

/// The scope an archive binds its records to.
fn archive_scope(scope: &ReadScope) -> DecisionArchiveScope {
    match scope {
        ReadScope::Tenant {
            tenant,
            zone,
            ledger,
        } => DecisionArchiveScope::Tenant {
            tenant: tenant.to_string(),
            zone: zone.clone(),
            ledger: ledger.clone(),
        },
        ReadScope::Stream {
            tenant,
            pdp_id,
            instance,
        } => DecisionArchiveScope::Stream {
            tenant: tenant.to_string(),
            pdp: pdp_id.clone(),
            instance: instance.clone(),
        },
    }
}

/// The read scope an archive's records were bound to: refused when the tenant it names is none.
fn read_scope(scope: &DecisionArchiveScope) -> Result<ReadScope, Failure> {
    let tenant_of = |named: &str| {
        permguard_core::identifier::Tenant::parse(named).ok_or_else(|| {
            Failure::usage(format!(
                "the archive is bound to the tenant `{named}`, which is not a tenant"
            ))
        })
    };
    Ok(match scope {
        DecisionArchiveScope::Tenant {
            tenant,
            zone,
            ledger,
        } => ReadScope::Tenant {
            tenant: tenant_of(tenant)?,
            zone: zone.clone(),
            ledger: ledger.clone(),
        },
        DecisionArchiveScope::Stream {
            tenant,
            pdp,
            instance,
        } => ReadScope::Stream {
            tenant: tenant_of(tenant)?,
            pdp_id: pdp.clone(),
            instance: instance.clone(),
        },
    })
}

/// Checks a decision export without asking the server that supplied it another question
/// (WP-6.3b, F-07): a record altered, a record of another scope, an envelope not signed by the
/// keys given, or a stream archive missing part of a batch exits `2`. A tenant view is a
/// subsequence by design: what proves each of its records is its own inclusion path.
fn verify_file(globals: &Globals, file: &str, keys: &[String]) -> Result<ExitCode, Failure> {
    let trace = Trace::new(globals.verbose);
    let named = crate::session::rooted(globals, file);
    trace.say(format!(
        "verifying the decision archive at {} without contacting a server",
        named.display()
    ));
    let text = std::fs::read_to_string(&named).map_err(|error| {
        Failure::usage(format!("reading {}: {error}", named.display())).named(
            "validation",
            permguard_core::codes::client::DECISION_EXPORT_UNREADABLE,
        )
    })?;
    let archive = parse_archive(&text).map_err(|refused| match refused {
        crate::export_file::Refused::Format(declared) => format_unsupported(&declared),
        crate::export_file::Refused::Malformed(error) => Failure::usage(format!(
            "{} is not a Permguard decision export: {error}",
            named.display()
        ))
        .named(
            "validation",
            permguard_core::codes::client::DECISION_EXPORT_MALFORMED,
        ),
    })?;
    let keys = crate::key_documents::read(globals, keys)?.unwrap_or_default();
    let (verified, report) = verify_archive(archive, &keys)?;
    render(&report, globals.output, &trace)?;
    if !verified {
        // A verification that ran and did not pass: exit 2 (TC-1, owner decision).
        return Err(Failure::not_passed(
            "this export cannot account for every record it contains: see the report above",
            permguard_core::codes::client::DECISIONS_UNVERIFIED,
        ));
    }

    Ok(ExitCode::from(EXIT_READY))
}

/// Whether every record belongs to the scope the archive binds them to, and if not, the binding
/// and the first record or batch outside it (after the review; BUG-0142).
///
/// The only instance of `pdp_id` the Host listener's decision consumer holds, or a usage
/// refusal naming the instances it holds, or why none can be listed (BUG-0040).
fn only_instance(globals: &Globals, pdp_id: &str, trace: &Trace) -> Result<String, Failure> {
    use permguard_client::host::StreamName;

    let unnamed = |why: String| {
        Failure::usage(format!(
            "--pdp {pdp_id} names a producer and not which of its instances: {why}; name one \
             with --instance"
        ))
    };
    // `decisions` refuses --host-endpoint, so the refusal names the routes it does read, and a
    // Host listener configured but unusable is refused with its own cause (BUG-0354).
    let store = crate::session::open_store(globals, trace)?;
    if crate::target::setting_value("host.endpoint", &store).is_none() {
        return Err(unnamed(
            "no Host listener is configured to list them: set PERMGUARD_HOST_ENDPOINT or run \
             `permguard config set host.endpoint <URL>`, or list them with `permguard host \
             streams runs data decisions --resource <ledger>`"
                .to_owned(),
        ));
    }
    let host = super::host::online_host(globals, trace).map_err(|failure| Failure {
        message: format!(
            "--pdp {pdp_id} names a producer and not which of its instances, and the Host \
             listener that lists them cannot be used: {}; name one with --instance",
            failure.message
        ),
        ..failure
    })?;
    let failed = |failure: permguard_client::catalog::Failure| Failure::from_client(&failure);
    let mut runs = Vec::new();
    for stream in host
        .streams()
        .map_err(failed)?
        .streams
        .iter()
        .filter(|stream| {
            stream.plane == "data" && stream.stream_type == "decisions" && stream.role == "consumer"
        })
    {
        for resource in &stream.resources {
            let frontier = host
                .stream_frontier(&StreamName {
                    plane: &stream.plane,
                    stream_type: &stream.stream_type,
                    resource: &resource.resource,
                })
                .map_err(failed)?;
            runs.extend(frontier.consumer);
        }
    }
    pick_instance(pdp_id, &runs).map_err(unnamed)
}

/// The only run `pdp_id` produced among `runs`, or why there is not one: none, or several, named.
fn pick_instance(
    pdp_id: &str,
    runs: &[permguard_host::api::streams::ConsumerRun],
) -> Result<String, String> {
    let instances: std::collections::BTreeSet<&str> = runs
        .iter()
        .filter(|run| run.producer.eq_ignore_ascii_case(pdp_id))
        .map(|run| run.run.as_str())
        .collect();
    match instances.len() {
        0 => Err("the Host holds no run of it".to_owned()),
        1 => Ok(instances.into_iter().next().unwrap_or_default().to_owned()),
        _ => Err(format!(
            "it has several, {}",
            instances.into_iter().collect::<Vec<_>>().join(", ")
        )),
    }
}

/// A stream's records name its producer and instance. A tenant is one ledger: the Host batches
/// that proved the records sign one resource, whose zone and ledger ids are the binding's where it
/// names an id; the decisions carry the zone and ledger names, which are the binding's where it
/// names a name. A marker carries no tenant, and is bound through the batch that proved it.
fn bound(
    scope: &DecisionArchiveScope,
    records: &[Value],
    resources: &std::collections::BTreeSet<String>,
) -> Result<(), String> {
    let text = |record: &Value, path: &[&str]| -> Option<String> {
        let mut held = record;
        for segment in path {
            held = held.get(*segment)?;
        }
        held.as_str().map(str::to_owned)
    };
    let named = |record: &Value| {
        format!(
            "{}/{} seq {}",
            text(record, &["stream", "id"]).unwrap_or_default(),
            text(record, &["stream", "instance"]).unwrap_or_default(),
            record
                .get("seq")
                .and_then(Value::as_u64)
                .unwrap_or_default()
        )
    };
    match scope {
        DecisionArchiveScope::Stream { pdp, instance, .. } => {
            match records.iter().find(|record| {
                text(record, &["stream", "id"]).as_deref() != Some(pdp.as_str())
                    || text(record, &["stream", "instance"]).as_deref() != Some(instance.as_str())
            }) {
                Some(record) => Err(format!(
                    "the archive is bound to the stream {pdp}/{instance}, and {} is not of it",
                    named(record)
                )),
                None => Ok(()),
            }
        }
        DecisionArchiveScope::Tenant {
            tenant,
            zone,
            ledger,
        } => {
            let binding = format!("{tenant}/{zone}/{ledger}");
            let is_id = |name: &str| {
                matches!(
                    permguard_core::catalog::Selector::parse(name),
                    permguard_core::catalog::Selector::Id(_)
                )
            };
            // The batches: one ledger, and its ids the binding's where the binding names ids.
            let mut ledgers = Vec::new();
            for resource in resources {
                match permguard_core::authz::Resource::parse(resource) {
                    // Of the bound tenant alone: a batch of another tenant's ledger proves
                    // nothing of this one, whatever its ids.
                    Ok(permguard_core::authz::Resource::Ledger {
                        tenant: signed,
                        zone_id,
                        ledger_id,
                        ..
                    }) if signed.to_string() == *tenant => {
                        ledgers.push((resource, zone_id, ledger_id))
                    }
                    Ok(permguard_core::authz::Resource::Ledger { .. }) => {
                        return Err(format!(
                            "the archive is bound to {binding}, and a batch proving its records \
                             signs `{resource}`, a ledger of another tenant"
                        ));
                    }
                    _ => {
                        return Err(format!(
                            "the archive is bound to {binding}, and a batch proving its records \
                             signs `{resource}`, which is no ledger"
                        ));
                    }
                }
            }
            if ledgers.len() > 1 {
                return Err(format!(
                    "the archive is bound to {binding}, and the batches proving its records sign \
                     {} ledgers: {}",
                    ledgers.len(),
                    ledgers
                        .iter()
                        .map(|(resource, _, _)| format!("`{resource}`"))
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            }
            if let Some((resource, zone_id, ledger_id)) = ledgers.first() {
                let differs = |bound: &str, signed: &str| is_id(bound) && !same(bound, signed);
                if differs(zone, zone_id) || differs(ledger, ledger_id) {
                    return Err(format!(
                        "the archive is bound to {binding}, and the batches proving its records \
                         sign `{resource}`"
                    ));
                }
            } else if (is_id(zone) || is_id(ledger))
                && records
                    .iter()
                    .any(|record| text(record, &["kind"]).as_deref() == Some("decision"))
            {
                // Bound by an id, and no batch signs a resource to compare it with.
                return Err(format!(
                    "the archive is bound to {binding} by id, and no batch proving its records \
                     names the ledger they belong to"
                ));
            }
            // A binding by name is tied to the ledger the batches sign through the decisions,
            // which carry the names: markers carry no tenant. An archive of markers alone, bound
            // by a name, whose batches sign a ledger, has nothing that ties that ledger to the
            // name, so it is not taken as that ledger's (BUG-0142); bound by ids, the batches
            // answer it above.
            let decides = records
                .iter()
                .any(|record| text(record, &["kind"]).as_deref() == Some("decision"));
            if (!is_id(zone) || !is_id(ledger)) && !decides && !ledgers.is_empty() {
                return Err(format!(
                    "the archive is bound to {binding} by name, and it holds no decision to tie \
                     that name to the ledger its batches sign: a marker carries no tenant. Export \
                     it bound by the ledger's ids to verify its markers"
                ));
            }
            // The decisions: the binding's names, where it names names.
            match records.iter().find(|record| {
                text(record, &["kind"]).as_deref() == Some("decision")
                    && ((!is_id(zone)
                        && text(record, &["store", "zone"]).as_deref() != Some(zone.as_str()))
                        || (!is_id(ledger)
                            && text(record, &["store", "ledger"]).as_deref()
                                != Some(ledger.as_str())))
            }) {
                Some(record) => Err(format!(
                    "the archive is bound to {binding}, and {} decided on {}/{}",
                    named(record),
                    text(record, &["store", "zone"]).unwrap_or_default(),
                    text(record, &["store", "ledger"]).unwrap_or_default()
                )),
                None => Ok(()),
            }
        }
    }
}

/// Whether two ids name the same thing, as hex or as UUID text.
fn same(left: &str, right: &str) -> bool {
    let plain = |id: &str| id.replace('-', "").to_ascii_lowercase();
    plain(left) == plain(right)
}

/// Whether a stream archive holds whole batches: its records are exactly the sequences the
/// envelopes the keys verify cover, so none was removed from either end of one (after the
/// review). A tenant archive is a subsequence by design and its paths are what proves it.
fn whole(
    scope: &DecisionArchiveScope,
    records: &[Value],
    envelopes: &[Value],
    keys: &[Jwk],
) -> bool {
    if matches!(scope, DecisionArchiveScope::Tenant { .. }) {
        return true;
    }
    let mut covered = std::collections::BTreeSet::new();
    for entry in envelopes {
        let range = match super::host_proof::host_batch(
            entry,
            Some(keys),
            permguard_core::domains::protected::DECISION_BATCH,
        ) {
            Some(Ok(batch)) => Some((batch.first_seq, batch.last_seq)),
            Some(Err(())) => None,
            None => serde_json::from_value::<Signed>(entry.clone())
                .ok()
                .and_then(|signed| signed.verify(keys).ok())
                .map(|attested| (attested.first_seq, attested.last_seq)),
        };
        if let Some((first, last)) = range {
            covered.extend(first..=last);
        }
    }
    let held: std::collections::BTreeSet<u64> = records
        .iter()
        .filter_map(|record| record.get("seq").and_then(Value::as_u64))
        .collect();
    held.len() == records.len() && held == covered
}

/// An archive, from JSON or YAML, its declared format read first (BUG-0145).
fn parse_archive(text: &str) -> Result<DecisionArchive, crate::export_file::Refused> {
    crate::export_file::read(
        text,
        permguard_core::domains::interface::DECISIONS_EXPORT_V1,
    )
}

/// The refusal of an archive that declares another format.
fn format_unsupported(declared: &str) -> Failure {
    Failure::usage(format!(
        "the archive declares export format `{declared}`; this CLI verifies `{}`",
        permguard_core::domains::interface::DECISIONS_EXPORT_V1
    ))
    .named(
        "validation",
        permguard_core::codes::client::DECISION_EXPORT_TYPE_UNSUPPORTED,
    )
}

/// Whether `archive` verifies under `keys`, and its report: refused before anything is checked
/// for another format or an export that is not whole, `truncated` or declaring `more` held
/// (BUG-0151, BUG-0377). Verified means the chain or every inclusion path
/// holds, no signature failed, and a non-empty archive carries at least one envelope the keys
/// verify: an archive stripped of its envelopes is well-formed and attributed to nobody.
fn verify_archive(
    archive: DecisionArchive,
    document: &KeyDocument,
) -> Result<(bool, DecisionsReport), Failure> {
    let keys = document.keys.as_slice();
    if archive.format != permguard_core::domains::interface::DECISIONS_EXPORT_V1 {
        return Err(format_unsupported(&archive.format));
    }
    if archive.summary.truncated || archive.summary.more {
        return Err(Failure::usage(if archive.summary.truncated {
            "the file is a truncated export, so it cannot establish a complete snapshot"
        } else {
            "the file declares more records held past its last, so it cannot establish a \
             complete snapshot"
        })
        .named(
            "validation",
            permguard_core::codes::client::DECISION_EXPORT_TRUNCATED,
        ));
    }
    let scope = read_scope(&archive.scope_binding)?;
    let checked = verify_under(
        &scope,
        &archive.records,
        &archive.envelopes,
        &archive.inclusion,
        Some(document),
    );
    let attributed = archive.records.is_empty() || checked.signatures > 0;
    let scoped = bound(&archive.scope_binding, &archive.records, &checked.resources);
    let verified = checked.holds()
        && attributed
        && scoped.is_ok()
        && whole(
            &archive.scope_binding,
            &archive.records,
            &archive.envelopes,
            keys,
        );
    let query = DecisionsQuery {
        tenant: None,
        zone: None,
        ledger: None,
        pdp: None,
        instance: None,
        from: None,
        limit: archive.records.len().max(1),
        since: None,
        decision: None,
        verify: false,
        keys: Vec::new(),
        ignore_workspace: true,
    };
    let mut report = report(
        &scope,
        Page {
            records: archive.records,
            members: Default::default(),
            proof: Vec::new(),
            inclusion: Vec::new(),
            next: archive.summary.next,
            more: archive.summary.more,
        },
        &filter_of(&query),
        Some(document),
    );
    let mut checked = checked;
    if let Err(outside) = scoped {
        // Said in the report, so a refusal for the scope is told from one for a proof.
        checked.refused.insert(0, outside);
    }
    report.verified = Some(checked);
    Ok((verified, report))
}

/// A read asked to verify whose proof did not hold: it ran and its subject did not pass, exit 2
/// (TC-1, owner decision of 2026-10-10).
fn unverified(report: &crate::decision_out::DecisionsReport) -> Result<(), Failure> {
    match &report.verified {
        Some(verified) if !verified.holds() => Err(Failure::not_passed(
            "these decisions did not verify: see the report above",
            permguard_core::codes::client::DECISIONS_UNVERIFIED,
        )),
        _ => Ok(()),
    }
}

/// How long a followed tail asks a control plane announcing `tail-wait` to hold a caught-up read:
/// under the server's own bound and the client's timeout (iteration 04).
pub(crate) const TAIL_WAIT_MS: u64 = 20_000;

/// A waited read that came back empty well before its wait was answered at once, by a control
/// plane with no room left for one more waiting read: the tail then idles as a poll does, rather
/// than asking again at once and adding to the load that refused it.
pub(crate) fn idle_after_an_early_answer(wait_ms: u64, asked: std::time::Instant, empty: bool) {
    const IDLE: std::time::Duration = std::time::Duration::from_secs(1);
    let elapsed = asked.elapsed();
    if wait_ms > 0 && empty && elapsed < IDLE {
        std::thread::sleep(IDLE - elapsed);
    }
}

/// Why a followed tail's read failed, as [`Recovery`] weighs it.
pub(crate) enum Failed<'a> {
    /// The surface refused the token sent: expired, revoked or suspended.
    TokenRefused,
    /// The surface could not be reached, or answered it could not serve now.
    Unreachable(&'a str),
    /// Anything else, which a tail does not outlast.
    Other,
}

/// What a followed tail does next after a read failed.
pub(crate) enum Resume {
    /// Drops the refused token and connects again with another.
    Reconnect,
    /// Waits, then reads again.
    Wait(std::time::Duration),
}

/// How a followed tail outlasts what a long run meets (`6-command-line`, a followed tail): a token
/// the client obtained that expires or is revoked is dropped and the tail connects again once with
/// another, while a token given as a file, which has no other, ends the tail (BUG-0467); a surface
/// away is read again after a wait that doubles from a second to thirty. A second refusal in a row,
/// or any other failure, ends the tail as before, and so does every failure of a tail not followed.
pub(crate) struct Recovery {
    reconnected: bool,
    wait: std::time::Duration,
}

impl Recovery {
    const FIRST: std::time::Duration = std::time::Duration::from_secs(1);
    const LONGEST: std::time::Duration = std::time::Duration::from_secs(30);

    pub(crate) fn new() -> Self {
        Self {
            reconnected: false,
            wait: Self::FIRST,
        }
    }

    /// A read came back: what failed before is behind.
    pub(crate) fn read(&mut self) {
        self.reconnected = false;
        self.wait = Self::FIRST;
    }

    /// What to do after `failed`, or `None` to end the tail.
    pub(crate) fn after(
        &mut self,
        globals: &Globals,
        follow: bool,
        failed: Failed<'_>,
    ) -> Option<Resume> {
        if !follow {
            return None;
        }
        match failed {
            Failed::TokenRefused if !self.reconnected && crate::client_token::sent_obtained() => {
                self.reconnected = true;
                crate::trace::warn(
                    "the token was refused, expired or revoked: another is obtained and the tail reads on",
                );
                crate::client_token::forget_refused(
                    globals,
                    permguard_core::codes::common::UNAUTHENTICATED,
                );
                Some(Resume::Reconnect)
            }
            Failed::Unreachable(reason) => {
                let wait = self.wait;
                self.wait = (self.wait * 2).min(Self::LONGEST);
                crate::trace::warn(format!("{reason}: read again in {}s", wait.as_secs()));
                Some(Resume::Wait(wait))
            }
            _ => None,
        }
    }
}

/// How a decision read failed, for [`Recovery`].
fn failed_of(error: &ReadError) -> Failed<'_> {
    match error {
        ReadError::Refused { code, .. }
            if code == permguard_core::codes::common::UNAUTHENTICATED =>
        {
            Failed::TokenRefused
        }
        // A surface that said it cannot serve now, whatever its code: `plane_not_ready` before a
        // plane is Ready, `store_unavailable` from the decision store, as the event tail weighs
        // them (BUG-0465).
        ReadError::Refused {
            class,
            code,
            detail,
            ..
        } if class == "unavailable" || code == permguard_core::codes::common::UNAVAILABLE => {
            Failed::Unreachable(detail)
        }
        ReadError::Unavailable(reason) => Failed::Unreachable(reason),
        _ => Failed::Other,
    }
}

/// The stream, as it arrives.
fn tail(globals: &Globals, query: &DecisionsQuery, follow: bool) -> Result<ExitCode, Failure> {
    let trace = Trace::new(globals.verbose);
    let (mut reader, mut scope) = connect(globals, query, &trace)?;
    let keys = key_set(globals, query)?;
    // No `until`: a tail is deliberately unbounded, which is what makes it a tail. It reads from
    // `next`, and idles when it has caught up.
    let mut window = ReadWindow {
        from: query.from.clone(),
        limit_records: query.limit,
        proof: query.verify,
        ..ReadWindow::default()
    };
    // A control plane announcing `tail-wait` holds a caught-up read until the next decision;
    // another is polled (iteration 04).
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
        idle_after_an_early_answer(window.wait_ms, asked, page.records.is_empty() && !more);
        window.from = Some(page.next.clone());
        if !page.records.is_empty() {
            let report = report(
                &scope,
                Page {
                    records: page.records,
                    members: page.members,
                    proof: page.proof,
                    inclusion: page.inclusion,
                    next: page.next,
                    more,
                },
                &filter_of(query),
                keys.as_ref(),
            );
            render(&report, globals.output, &trace)?;
            // A followed tail stops at the first page that does not verify: what follows a
            // record the store cannot account for is not read as if it were.
            unverified(&report)?;
        }
        if !follow {
            break;
        }
        window.wait_ms = 0;
        if !more {
            if waits {
                window.wait_ms = TAIL_WAIT_MS;
            } else {
                // Idle rather than busy: a tail that spins is a tail that costs
                // the control plane more than the decisions do.
                std::thread::sleep(std::time::Duration::from_secs(1));
            }
        }
    }

    Ok(ExitCode::from(EXIT_READY))
}

/// One decision, by the identifier its caller was given back.
fn get(globals: &Globals, query: &DecisionsQuery, id: &str) -> Result<ExitCode, Failure> {
    let trace = Trace::new(globals.verbose);
    let (reader, scope) = connect(globals, query, &trace)?;
    // Bounded to a snapshot like an export: a search for one identifier over a stream that keeps
    // growing would otherwise never conclude that the identifier is absent.
    let mut window = ReadWindow {
        from: query.from.clone(),
        limit_records: query.limit.max(500),
        ..ReadWindow::default()
    };

    // The markers read on the way: a decision's governing marker precedes it (BUG-0344).
    let mut keys = crate::decisions::MarkerKeys::default();
    for page_number in 0..MAX_PAGES {
        let page = reader.read(&scope, &window).map_err(read_failure)?;
        if page_number == 0 {
            window.until = Some(page.high_watermark.clone());
        }
        keys.extend(&page.records);
        if let Some(record) = page
            .records
            .iter()
            .find(|record| record.get("id").and_then(Value::as_str) == Some(id))
        {
            let report = DecisionReport {
                record: record.clone(),
                keys: keys.governing(record),
            };
            render(&report, globals.output, &trace)?;

            return Ok(ExitCode::from(EXIT_READY));
        }
        if !page.more {
            break;
        }
        window.from = Some(page.next);
    }

    // A plane writes its record locally before it answers, and ships it to the control plane in
    // batches afterwards — so a decision made a moment ago is durable, and not yet here. The
    // refusal says so, or a script reads "not found" as "never happened".
    Err(Failure::usage(format!(
        "no decision in this scope carries the identifier `{id}` — a plane ships its records to \
         the control plane in batches, so a decision made moments ago may not have arrived yet: \
         retry in a few seconds before concluding it does not exist"
    ))
    .named(
        "not_found",
        permguard_core::codes::stream::DECISION_NOT_FOUND,
    ))
}

/// The reader, and what it is reading.
/// Which key signed which stretch of one producer stream, public keys included.
fn signers(
    globals: &Globals,
    query: &SignersQuery,
    from_seq: Option<u64>,
    until_seq: Option<u64>,
) -> Result<ExitCode, Failure> {
    // A ledger's decisions come from many producer runs, each signed by its own keys, and the
    // decision log serves signers per run: there is no per-ledger listing to answer, and a merged
    // one would not say which key signed which run (BUG-0131).
    let run_not_named = || {
        Failure::usage(
            "a signer manifest belongs to one producer run, not to a ledger: every decision record \
             names the run that wrote it, which `decisions list` prints as `pdp` and `instance`; \
             name it with --pdp and --instance, a Host's id and run as printed",
        )
    };
    if query.pdp.is_none() {
        return Err(run_not_named());
    }
    let trace = Trace::new(globals.verbose);
    let stream = DecisionsQuery {
        tenant: query.tenant.clone(),
        zone: None,
        ledger: None,
        pdp: query.pdp.clone(),
        instance: query.instance.clone(),
        from: None,
        limit: 1,
        since: None,
        decision: None,
        verify: false,
        keys: Vec::new(),
        ignore_workspace: true,
    };
    let (reader, scope) = connect(globals, &stream, &trace)?;
    let ReadScope::Stream {
        tenant,
        pdp_id,
        instance,
    } = scope
    else {
        return Err(run_not_named());
    };

    let document = reader
        .signers(
            tenant,
            &pdp_id,
            &instance,
            from_seq.unwrap_or(0),
            until_seq.unwrap_or(0),
        )
        .map_err(read_failure)?;
    render(
        &DecisionSignersReport {
            scope: format!("{pdp_id}/{instance}"),
            document,
        },
        globals.output,
        &trace,
    )?;

    Ok(ExitCode::from(EXIT_READY))
}

fn connect(
    globals: &Globals,
    query: &DecisionsQuery,
    trace: &Trace,
) -> Result<(Box<dyn DecisionLog>, ReadScope), Failure> {
    let store = open_store(globals, trace)?;

    // A producer named alone (BUG-0040): the only instance the Host listener lists of it is
    // read; with several, or none, the refusal names what there is.
    let instance = match (&query.pdp, &query.instance) {
        (Some(pdp_id), None) => Some(only_instance(globals, pdp_id, trace)?),
        (_, instance) => instance.clone(),
    };
    // A producer stream is named outright; anything else is one tenant's
    // records, resolved the way every other command resolves a store.
    if let (Some(pdp_id), Some(instance)) = (&query.pdp, &instance) {
        let target = target::resolve(
            crate::target::Plane::Control,
            &Asked {
                tenant: query.tenant.clone(),
                zone: None,
                ledger: None,
                ignore_workspace: true,
            },
            globals,
            &store,
            trace,
        )?;
        trace.say(format!(
            "reading the whole stream of {pdp_id}/{instance} from {}",
            target.endpoint
        ));
        let reader = decisions::client(
            &target.endpoint,
            &target::plane_tls(globals, &store, trace, &target.identifier)?,
            crate::narrator::for_run(globals.verbose),
        )
        .map_err(Failure::usage)?;

        return Ok((
            reader,
            ReadScope::Stream {
                tenant: target.tenant,
                pdp_id: as_records_print(pdp_id),
                instance: as_records_print(instance),
            },
        ));
    }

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
    let (Some(zone), Some(ledger)) = (target.zone.clone(), target.ledger.clone()) else {
        return Err(Failure::usage(
            "which decisions? name a zone and a ledger (--zone/--ledger), stand in a workspace, \
             or read a whole producer stream with --pdp/--instance",
        ));
    };
    trace.say(format!(
        "reading {}/{zone}/{ledger} from {}",
        target.tenant, target.endpoint
    ));
    let reader = decisions::client(
        &target.endpoint,
        &target::plane_tls(globals, &store, trace, &target.identifier)?,
        crate::narrator::for_run(globals.verbose),
    )
    .map_err(Failure::usage)?;

    Ok((
        reader,
        ReadScope::Tenant {
            tenant: target.tenant,
            zone,
            ledger,
        },
    ))
}

/// The producer's published key set, when one was given.
fn key_set(globals: &Globals, query: &DecisionsQuery) -> Result<Option<KeyDocument>, Failure> {
    crate::key_documents::read(globals, &query.keys)
}

fn read_failure(error: ReadError) -> Failure {
    match error {
        // The one refusal a consumer must act on rather than retry: it lost
        // records, and it is being told where the remaining ones begin.
        ReadError::Expired {
            oldest,
            oldest_sequence,
            requested_sequence,
        } => Failure::usage(format!(
            "this offset stands at {requested_sequence} and the oldest still held is \
             {oldest_sequence}: the {} records in between left on the retention schedule. Resume \
             from `{oldest}`, and record the gap — this is retention working, not the store being \
             broken",
            oldest_sequence.saturating_sub(requested_sequence)
        ))
        .named("not_found", permguard_core::codes::stream::OFFSET_EXPIRED),
        // The class the server named it with (BUG-0127): `scope_unknown` is `not_found`, a
        // denial at the gate carries none, and only a refusal that named nothing is `validation`.
        ReadError::Refused {
            class,
            code,
            detail,
        } => {
            let denied = [
                permguard_core::codes::common::UNAUTHENTICATED,
                permguard_core::codes::common::FORBIDDEN,
            ]
            .contains(&code.as_str());
            let class = match class.as_str() {
                "" if denied => String::new(),
                "" => "validation".to_owned(),
                _ => class,
            };
            let failed = if class == "unavailable" {
                Failure::unavailable(detail)
            } else {
                Failure::usage(detail)
            };
            failed.named(class, code)
        }
        ReadError::Unavailable(detail) => Failure::unavailable(detail).named(
            "unavailable",
            permguard_core::codes::client::DECISION_LOG_UNREACHABLE,
        ),
    }
}

#[cfg(test)]
mod host_verify {
    //! WP-6.2b (owner decision of 2026-10-19): a page of decisions a Host's stream recorded is
    //! verified through the `host-batch-v1` entry its engine sealed, as `events verify` does.

    #![allow(clippy::expect_used, clippy::unwrap_used)]

    use permguard_decisions::record::{
        ActionRef, Body, Build, Commitments, DecisionBody, GENESIS, Inputs, MarkerBody, Party,
        Reason, Record, Sampling, StoreRef, Stream,
    };

    use super::super::host_proof::testing::{Key, sealed};
    use super::*;
    use crate::decisions::verify;
    use permguard_decisions::{merkle, record};

    fn build() -> Build {
        Build {
            version: "0.1.0".to_owned(),
            build: None,
            engines: None,
        }
    }

    /// A marker and a decision of the run `[7; 16]` of the Host `[1; 16]`, chained.
    fn records() -> Vec<Value> {
        let mut prev = GENESIS.to_owned();
        (1..=2u64)
            .map(|seq| {
                let body = if seq == 1 {
                    Body::Marker(Box::new(MarkerBody {
                        predecessor: None,
                        pdp: build(),
                        sampling: Sampling {
                            permits: "1.0".to_owned(),
                        },
                        commitments: Commitments {
                            alg: "HMAC-SHA256".to_owned(),
                            key_version: "v1".to_owned(),
                            key_fingerprint: None,
                        },
                        pseudonyms: None,
                    }))
                } else {
                    Body::Decision(Box::new(DecisionBody {
                        id: "d-2".to_owned(),
                        pdp: build(),
                        store: StoreRef {
                            zone: "acme".to_owned(),
                            ledger: "main".to_owned(),
                            commit: "sha256:ec1773bf".to_owned(),
                            counter: 1,
                            profile: "default".to_owned(),
                        },
                        subject: Party {
                            kind: "User".to_owned(),
                            id: "pseudo:v1:9f2c".to_owned(),
                            properties: None,
                        },
                        resource: Party {
                            kind: "Document".to_owned(),
                            id: "budget".to_owned(),
                            properties: None,
                        },
                        action: ActionRef {
                            name: "read".to_owned(),
                        },
                        principal: None,
                        inputs: Inputs::default(),
                        decision: true,
                        outcome: None,
                        causes: None,
                        policies: vec!["policy-1".to_owned()],
                        reason: Reason {
                            code: "200".to_owned(),
                        },
                        trace: None,
                        request_id: None,
                        context: None,
                        latency_us: 143,
                        event: None,
                        interface: None,
                        actor: None,
                        question: None,
                        descriptors: None,
                        token_status: None,
                    }))
                };
                let value = Record {
                    v: permguard_decisions::record::VERSION,
                    stream: Stream::new("01".repeat(16), "07".repeat(16)),
                    seq,
                    prev: prev.clone(),
                    at: "2026-10-19T10:00:00Z".to_owned(),
                    body,
                }
                .to_value()
                .expect("a record");
                prev = record::digest_of(&value).expect("a digest");
                value
            })
            .collect()
    }

    /// The records, their Host entry and one path per record.
    fn page(key: &Key) -> (Vec<Value>, Vec<Value>, Vec<Value>) {
        let records = records();
        let bytes: Vec<Vec<u8>> = records
            .iter()
            .map(|record| permguard_stream::jcs::canonicalize(record).expect("canonical"))
            .collect();
        let leaves: Vec<String> = records
            .iter()
            .map(|record| record::digest_of(record).expect("a digest"))
            .collect();
        let root = merkle::root(&leaves).expect("a root");
        let proof = vec![sealed(
            key,
            permguard_core::domains::protected::DECISION_BATCH,
            permguard_core::domains::digest::DECISION_RECORD,
            &"01".repeat(16),
            &"07".repeat(16),
            1,
            &bytes,
        )];
        let inclusion = (0..2)
            .map(|at| {
                serde_json::json!({
                    "seq": at + 1,
                    "leaf": leaves[at],
                    "root": root,
                    "path": merkle::path(&leaves, at).expect("a path"),
                })
            })
            .collect();
        (records, proof, inclusion)
    }

    #[test]
    fn a_tenant_page_of_host_records_is_included_under_its_sealing_key() {
        let key = Key::new("k1");
        let (records, proof, inclusion) = page(&key);
        let tenant = ReadScope::Tenant {
            tenant: permguard_core::identifier::Tenant::Application,
            zone: "acme".to_owned(),
            ledger: "main".to_owned(),
        };
        let verified = verify(&tenant, &records, &proof, &inclusion, Some(&[key.jwk()]));
        assert_eq!(verified.included, Some(2));
        assert_eq!(verified.not_included, Some(0));
        assert_eq!((verified.signatures, verified.signatures_failed), (1, 0));
        let refused = verify(
            &tenant,
            &records,
            &proof,
            &inclusion,
            Some(&[Key::new("k1").jwk()]),
        );
        assert_eq!(refused.signatures_failed, 1);
    }

    /// BUG-0141: a record is included only through a batch of its own stream and run covering
    /// its sequence; another producer's batch over the same leaves proves nothing about it.
    #[test]
    fn a_tenant_record_is_not_included_through_another_producers_batch() {
        let key = Key::new("k1");
        let (records, _, inclusion) = page(&key);
        let tenant = ReadScope::Tenant {
            tenant: permguard_core::identifier::Tenant::Application,
            zone: "acme".to_owned(),
            ledger: "main".to_owned(),
        };
        let bytes: Vec<Vec<u8>> = records
            .iter()
            .map(|record| permguard_stream::jcs::canonicalize(record).expect("canonical"))
            .collect();
        let forged = |producer: &str, first: u64| {
            vec![sealed(
                &key,
                permguard_core::domains::protected::DECISION_BATCH,
                permguard_core::domains::digest::DECISION_RECORD,
                producer,
                &"07".repeat(16),
                first,
                &bytes,
            )]
        };
        for (proof, what) in [
            (forged(&"02".repeat(16), 1), "another producer's batch"),
            (forged(&"01".repeat(16), 900), "a batch of other sequences"),
        ] {
            let verified = verify(&tenant, &records, &proof, &inclusion, Some(&[key.jwk()]));
            assert_eq!(verified.signatures, 1, "{what}: the signature itself holds");
            assert_eq!(verified.included, Some(0), "{what}");
            assert_eq!(verified.not_included, Some(2), "{what}");
            assert!(!verified.holds(), "{what}");
            assert!(
                verified.refused[0].contains("its own stream"),
                "{what}: {:?}",
                verified.refused
            );
        }
    }

    /// BUG-0113: a Host run named by UUID text reads the run the records print as hex, and its
    /// batch, which names its producer as UUID text, attests it.
    #[test]
    fn a_host_run_is_read_and_attested_whichever_spelling_its_ids_take() {
        assert_eq!(
            as_records_print("01A1E94C-BD78-7A49-923F-C7435DC3FAE4"),
            "01a1e94cbd787a49923fc7435dc3fae4"
        );
        assert_eq!(as_records_print("pdp-eu-west-1"), "pdp-eu-west-1");
        let batch = crate::host_proof::HostBatch {
            producer: "01010101-0101-0101-0101-010101010101".to_owned(),
            run: "07".repeat(16),
            first_seq: 1,
            last_seq: 2,
            head: String::new(),
            merkle_root: String::new(),
            resource: String::new(),
            previous_head: String::new(),
            created_at: String::new(),
            kid: String::new(),
        };
        assert!(batch.covers(&"01".repeat(16), &"07".repeat(16), 2));
        assert!(!batch.covers(&"02".repeat(16), &"07".repeat(16), 2));

        // The batch an engine seals names its producer as UUID text, the records as hex.
        let key = Key::new("k1");
        let (records, _, inclusion) = page(&key);
        let bytes: Vec<Vec<u8>> = records
            .iter()
            .map(|record| permguard_stream::jcs::canonicalize(record).expect("canonical"))
            .collect();
        let proof = vec![sealed(
            &key,
            permguard_core::domains::protected::DECISION_BATCH,
            permguard_core::domains::digest::DECISION_RECORD,
            "01010101-0101-0101-0101-010101010101",
            &"07".repeat(16),
            1,
            &bytes,
        )];
        let stream = ReadScope::Stream {
            tenant: permguard_core::identifier::Tenant::Application,
            pdp_id: "01".repeat(16),
            instance: "07".repeat(16),
        };
        let verified = verify(&stream, &records, &proof, &inclusion, Some(&[key.jwk()]));
        assert_eq!(verified.chain, Some(true), "{:?}", verified.chain_detail);
        assert!(verified.holds());
    }

    /// BUG-0114: a batch signed by a key the key set does not carry is not a failed signature:
    /// its records are named as signed by a key not given.
    #[test]
    fn a_batch_signed_by_a_key_not_given_is_reported_as_such() {
        let key = Key::new("k1");
        let (records, proof, inclusion) = page(&key);
        let tenant = ReadScope::Tenant {
            tenant: permguard_core::identifier::Tenant::Application,
            zone: "acme".to_owned(),
            ledger: "main".to_owned(),
        };
        let other = Key::new("k2");
        let verified = verify(&tenant, &records, &proof, &inclusion, Some(&[other.jwk()]));
        assert_eq!(verified.signatures_failed, 0, "not a failed signature");
        assert_eq!(verified.signatures_unkeyed, 1);
        assert_eq!(verified.not_included, Some(2));
        assert!(
            !verified.holds(),
            "a batch no key given judges is not verified (DEC-0011)"
        );
        assert!(
            verified
                .refused
                .iter()
                .all(|why| why.contains("a key not given")),
            "{:?}",
            verified.refused
        );
    }

    /// BUG-0143: a record that appears twice is counted once, and the copy is refused by name.
    #[test]
    fn a_duplicated_tenant_record_is_refused_and_counted_once() {
        let key = Key::new("k1");
        let (mut records, proof, inclusion) = page(&key);
        records.push(records[1].clone());
        let tenant = ReadScope::Tenant {
            tenant: permguard_core::identifier::Tenant::Application,
            zone: "acme".to_owned(),
            ledger: "main".to_owned(),
        };
        let verified = verify(&tenant, &records, &proof, &inclusion, Some(&[key.jwk()]));
        assert_eq!(verified.included, Some(2));
        assert_eq!(verified.not_included, Some(1));
        assert!(!verified.holds());
        assert_eq!(verified.refused.len(), 1, "{:?}", verified.refused);
        assert!(
            verified.refused[0].contains("seq 2") && verified.refused[0].contains("twice"),
            "{:?}",
            verified.refused
        );
    }

    /// `records`, carried into the run `run` as releases 0.1.34 to 0.1.39 wrote a copy: its run,
    /// sequence and predecessor those of the new place, nothing naming the original.
    fn carried_into(records: &[Value], run: &str) -> Vec<Value> {
        let mut prev = GENESIS.to_owned();
        records
            .iter()
            .enumerate()
            .map(|(at, record)| {
                let mut copy = record.clone();
                copy["stream"]["instance"] = Value::from(run);
                copy["seq"] = Value::from(at as u64 + 1);
                copy["prev"] = Value::from(prev.clone());
                prev = record::digest_of(&copy).expect("a digest");
                copy
            })
            .collect()
    }

    /// Each run's records with its Host entry and one path per record, the runs in order.
    fn proven(key: &Key, runs: &[(&str, Vec<Value>)]) -> (Vec<Value>, Vec<Value>, Vec<Value>) {
        let (mut records, mut proof, mut inclusion) = (Vec::new(), Vec::new(), Vec::new());
        for (run, held) in runs {
            let bytes: Vec<Vec<u8>> = held
                .iter()
                .map(|record| permguard_stream::jcs::canonicalize(record).expect("canonical"))
                .collect();
            let leaves: Vec<String> = held
                .iter()
                .map(|record| record::digest_of(record).expect("a digest"))
                .collect();
            let root = merkle::root(&leaves).expect("a root");
            proof.push(sealed(
                key,
                permguard_core::domains::protected::DECISION_BATCH,
                permguard_core::domains::digest::DECISION_RECORD,
                &"01".repeat(16),
                run,
                1,
                &bytes,
            ));
            inclusion.extend((0..held.len()).map(|at| {
                serde_json::json!({
                    "seq": at + 1,
                    "leaf": leaves[at],
                    "root": root,
                    "path": merkle::path(&leaves, at).expect("a path"),
                })
            }));
            records.extend(held.iter().cloned());
        }
        (records, proof, inclusion)
    }

    /// BUG-0408: a decision carried into another run before copies named their original is held
    /// twice; the verification names it with both places, keeps both records, and still holds.
    /// The marker carried with it is not compared.
    #[test]
    fn a_decision_carried_without_its_original_named_is_reported_and_both_are_kept() {
        let key = Key::new("k1");
        let (original, copy) = ("07".repeat(16), "08".repeat(16));
        let (held, proof, inclusion) = proven(
            &key,
            &[
                (original.as_str(), records()),
                (copy.as_str(), carried_into(&records(), &copy)),
            ],
        );
        let verified = verify(&tenant(), &held, &proof, &inclusion, Some(&[key.jwk()]));
        assert_eq!(verified.included, Some(4), "{:?}", verified.refused);
        assert_eq!(verified.not_included, Some(0));
        assert!(verified.holds(), "a duplicate is no failure");
        assert_eq!(verified.duplicated.len(), 1, "{:?}", verified.duplicated);
        let said = &verified.duplicated[0];
        assert!(
            said.starts_with("decision `d-2` is held at 2 places"),
            "{said}"
        );
        let host = "01".repeat(16);
        assert!(
            said.contains(&format!("`{host}/{original}` seq 2, `{host}/{copy}` seq 2")),
            "{said}"
        );

        // A copy that names its original is the same decision held twice, and said so alike.
        let mut named = carried_into(&records(), &copy);
        named[1]["stream"]["carried_from"] = serde_json::json!({"instance": original, "seq": 2});
        let (held, proof, inclusion) = proven(
            &key,
            &[(original.as_str(), records()), (copy.as_str(), named)],
        );
        let verified = verify(&tenant(), &held, &proof, &inclusion, Some(&[key.jwk()]));
        assert!(verified.holds());
        assert_eq!(verified.duplicated.len(), 1, "{:?}", verified.duplicated);
    }

    /// BUG-0408: two decisions under one `id` that differ in anything but their place, as a
    /// temporal occurrence decided again, are two recordings: both kept, neither reported.
    #[test]
    fn two_decisions_alike_but_not_identical_are_both_kept_and_not_reported() {
        let key = Key::new("k1");
        let (first, second) = ("07".repeat(16), "08".repeat(16));
        let mut again = records();
        again[1]["latency_us"] = Value::from(144);
        let (held, proof, inclusion) = proven(
            &key,
            &[
                (first.as_str(), records()),
                (second.as_str(), carried_into(&again, &second)),
            ],
        );
        let verified = verify(&tenant(), &held, &proof, &inclusion, Some(&[key.jwk()]));
        assert_eq!(verified.included, Some(4));
        assert!(verified.holds());
        assert!(verified.duplicated.is_empty(), "{:?}", verified.duplicated);
    }

    fn tenant() -> ReadScope {
        ReadScope::Tenant {
            tenant: permguard_core::identifier::Tenant::Application,
            zone: "acme".to_owned(),
            ledger: "main".to_owned(),
        }
    }

    #[test]
    fn a_host_run_read_as_a_stream_is_attested_by_its_batch() {
        let key = Key::new("k1");
        let (records, proof, inclusion) = page(&key);
        let stream = ReadScope::Stream {
            tenant: permguard_core::identifier::Tenant::Application,
            pdp_id: "01".repeat(16),
            instance: "07".repeat(16),
        };
        let verified = verify(&stream, &records, &proof, &inclusion, Some(&[key.jwk()]));
        assert_eq!(verified.chain, Some(true), "{:?}", verified.chain_detail);
        // A batch of another run attests nothing of this one.
        let other = vec![sealed(
            &key,
            permguard_core::domains::protected::DECISION_BATCH,
            permguard_core::domains::digest::DECISION_RECORD,
            &"01".repeat(16),
            &"08".repeat(16),
            1,
            &[b"{}".to_vec(), b"{}".to_vec()],
        )];
        let unattested = verify(&stream, &records, &other, &inclusion, Some(&[key.jwk()]));
        assert_eq!(unattested.chain, Some(false));
    }
}

#[cfg(test)]
mod archive_verify {
    //! WP-6.3b (owner decision of 2026-10-20, F-07): `decisions export` writes a self-contained
    //! archive, and `decisions verify --file --keys` checks it offline.

    #![allow(clippy::expect_used, clippy::unwrap_used)]

    use permguard_decisions::record::{
        Body, Build, Commitments, GENESIS, MarkerBody, Record, Sampling, Stream,
    };

    use super::super::host_proof::testing::{Key, sealed};
    use super::*;
    use permguard_decisions::{merkle, record};

    /// A key document of `keys`, no revocation.
    fn held(keys: &[Jwk]) -> KeyDocument {
        KeyDocument {
            keys: keys.to_vec(),
            revoked: Default::default(),
        }
    }

    /// Three markers of the run `run` of the producer `pdp`, each two hex digits repeated.
    fn records_by(pdp: &str, run: &str) -> Vec<Value> {
        let mut prev = GENESIS.to_owned();
        (1..=3u64)
            .map(|seq| {
                let value = Record {
                    v: permguard_decisions::record::VERSION,
                    stream: Stream::new(pdp.repeat(16), run.repeat(16)),
                    seq,
                    prev: prev.clone(),
                    at: "2026-10-20T10:00:00Z".to_owned(),
                    body: Body::Marker(Box::new(MarkerBody {
                        predecessor: None,
                        pdp: Build {
                            version: "0.1.0".to_owned(),
                            build: None,
                            engines: None,
                        },
                        sampling: Sampling {
                            permits: "1.0".to_owned(),
                        },
                        commitments: Commitments {
                            alg: "HMAC-SHA256".to_owned(),
                            key_version: format!("v{seq}"),
                            key_fingerprint: None,
                        },
                        pseudonyms: None,
                    })),
                }
                .to_value()
                .expect("a record");
                prev = record::digest_of(&value).expect("a digest");
                value
            })
            .collect()
    }

    /// An export of `scope` signed by `key`.
    fn archive(key: &Key, scope: DecisionArchiveScope) -> DecisionArchive {
        archive_of(key, scope, "07")
    }

    /// An export of `scope` of the run `run`, signed by `key`.
    fn archive_of(key: &Key, scope: DecisionArchiveScope, run: &str) -> DecisionArchive {
        archive_by(key, scope, "01", run)
    }

    /// An export of `scope` of the run `run` of the producer `pdp`, signed by `key`.
    fn archive_by(key: &Key, scope: DecisionArchiveScope, pdp: &str, run: &str) -> DecisionArchive {
        archive_holding(key, scope, pdp, run, records_by(pdp, run))
    }

    /// An export of `scope` of `records`, the run `run` of the producer `pdp`, signed by `key`.
    fn archive_holding(
        key: &Key,
        scope: DecisionArchiveScope,
        pdp: &str,
        run: &str,
        records: Vec<Value>,
    ) -> DecisionArchive {
        let bytes: Vec<Vec<u8>> = records
            .iter()
            .map(|record| permguard_stream::jcs::canonicalize(record).expect("canonical"))
            .collect();
        let leaves: Vec<String> = records
            .iter()
            .map(|record| record::digest_of(record).expect("a digest"))
            .collect();
        let root = merkle::root(&leaves).expect("a root");
        DecisionArchive {
            format: permguard_core::domains::interface::DECISIONS_EXPORT_V1.to_owned(),
            scope_binding: scope,
            summary: DecisionArchiveSummary::default(),
            envelopes: vec![sealed(
                key,
                permguard_core::domains::protected::DECISION_BATCH,
                permguard_core::domains::digest::DECISION_RECORD,
                &pdp.repeat(16),
                &run.repeat(16),
                1,
                &bytes,
            )],
            inclusion: (0..records.len())
                .map(|at| {
                    serde_json::json!({
                        "seq": at + 1,
                        "leaf": leaves[at],
                        "root": root,
                        "path": merkle::path(&leaves, at).expect("a path"),
                    })
                })
                .collect(),
            records,
            report: None,
        }
    }

    fn scopes() -> [DecisionArchiveScope; 2] {
        [
            DecisionArchiveScope::Stream {
                tenant: "application".to_owned(),
                pdp: "01".repeat(16),
                instance: "07".repeat(16),
            },
            // A tenant view of markers, which carry no tenant, is bound by the ids its batches
            // sign (BUG-0142).
            DecisionArchiveScope::Tenant {
                tenant: "application".to_owned(),
                zone: super::super::host_proof::testing::ZONE_ID.to_owned(),
                ledger: super::super::host_proof::testing::LEDGER_ID.to_owned(),
            },
        ]
    }

    fn scratch(tag: &str) -> std::path::PathBuf {
        let root = std::env::temp_dir().join(format!(
            "permguard-decision-archive-{tag}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("a directory");
        root
    }

    fn globals(workdir: &std::path::Path) -> Globals {
        Globals {
            output: crate::output::OutputFormat::Json,
            verbose: false,
            workdir: workdir.to_path_buf(),
            config: None,
            control_plane: None,
            control_endpoint: None,
            data_plane: None,
            data_endpoint: None,
            spiffe_socket: None,
            spiffe_id: None,
            platform_anchor: None,
            host_endpoint: None,
            volume: None,
            token_file: None,
            access_key: None,
            secret_key_file: None,
            platform: None,
            platform_endpoint: None,
            accept_identity: None,
            authority_tls_ca_file: None,
            authority_tls_server_name: None,
            tls_ca_file: None,
            tls_cert_file: None,
            tls_key_file: None,
            tls_server_name: None,
            tls_skip_verify: false,
        }
    }

    /// The archive at `archive.json` and the key set at `keys.json` below a fresh directory.
    fn written(tag: &str, archive: &DecisionArchive, key: &Key) -> std::path::PathBuf {
        let root = scratch(tag);
        std::fs::write(
            root.join("archive.json"),
            serde_json::to_vec(archive).expect("JSON"),
        )
        .expect("written");
        std::fs::write(
            root.join("keys.json"),
            serde_json::to_vec(&serde_json::json!({"keys": [key.jwk()]})).expect("JSON"),
        )
        .expect("written");
        root
    }

    #[test]
    fn a_decision_export_is_a_self_contained_archive() {
        let key = Key::new("k1");
        for scope in scopes() {
            let held = archive(&key, scope.clone());
            let json = serde_json::to_string(&held).expect("JSON");
            assert!(
                !json.contains("\"report\""),
                "the terminal page is not archived"
            );
            let read = parse_archive(&json).expect("it reads back");
            assert_eq!(
                read.format,
                permguard_core::domains::interface::DECISIONS_EXPORT_V1
            );
            assert_eq!(read.scope_binding, scope);
            assert_eq!(read.records, held.records);
            assert_eq!(read.envelopes, held.envelopes);
            assert_eq!(read.inclusion, held.inclusion);
            let yaml = serde_norway::to_string(&held).expect("YAML");
            assert_eq!(
                parse_archive(&yaml).expect("it reads").records,
                held.records
            );
        }
    }

    #[test]
    fn an_untouched_decision_export_verifies_offline() {
        let key = Key::new("k1");
        for scope in scopes() {
            let (verified, report) =
                verify_archive(archive(&key, scope.clone()), &held(&[key.jwk()]))
                    .ok()
                    .expect("checked");
            assert!(verified, "{scope:?}: {:?}", report.verified);
            let root = written(
                &format!(
                    "untouched-{}",
                    matches!(scope, DecisionArchiveScope::Stream { .. })
                ),
                &archive(&key, scope),
                &key,
            );
            assert!(
                verify_file(&globals(&root), "archive.json", &["keys.json".to_string()]).is_ok()
            );
        }
    }

    #[test]
    fn an_altered_record_in_a_decision_export_exits_2() {
        let key = Key::new("k1");
        for scope in scopes() {
            let mut altered = archive(&key, scope.clone());
            altered.records[1]["commitments"]["key_version"] = serde_json::json!("v9");
            let (verified, _) = verify_archive(altered.clone(), &held(&[key.jwk()]))
                .ok()
                .expect("checked");
            assert!(!verified, "{scope:?}");
            let root = written(
                &format!(
                    "altered-{}",
                    matches!(scope, DecisionArchiveScope::Stream { .. })
                ),
                &altered,
                &key,
            );
            let refused = verify_file(&globals(&root), "archive.json", &["keys.json".to_string()])
                .expect_err("an altered record");
            assert_eq!(refused.status, crate::failure::EXIT_NOT_READY);
            assert_eq!(
                refused.code,
                permguard_core::codes::client::DECISIONS_UNVERIFIED
            );

            // Its envelopes stripped: well-formed and attributed to nobody.
            let mut stripped = archive(&key, scope.clone());
            stripped.envelopes.clear();
            assert!(
                !verify_archive(stripped, &held(&[key.jwk()]))
                    .ok()
                    .expect("checked")
                    .0
            );
            // Signed by a key the set does not hold.
            let other = Key::new("k1");
            assert!(
                !verify_archive(archive(&key, scope), &held(&[other.jwk()]))
                    .ok()
                    .expect("checked")
                    .0
            );
        }
    }

    /// BUG-0344: a run whose keys changed is marked again. An export of a marker written before
    /// fingerprints, then two naming two keys under one version, verifies offline, each marker's
    /// fingerprints are what it carries, and a fingerprint changed by hand does not verify.
    #[test]
    fn an_export_of_a_run_marked_again_under_another_key_verifies() {
        let key = Key::new("k1");
        let fingerprints = [None, Some("aa"), Some("bb")];
        let mut records = records_by("01", "07");
        let mut prev = GENESIS.to_owned();
        for (record, fingerprint) in records.iter_mut().zip(fingerprints) {
            record["commitments"]["key_version"] = serde_json::json!("v1");
            if let Some(fingerprint) = fingerprint {
                record["commitments"]["key_fingerprint"] =
                    serde_json::json!(fingerprint.repeat(16));
                record["pseudonyms"] = serde_json::json!({
                    "alg": "HMAC-SHA256",
                    "key_version": "v1",
                    "key_fingerprint": fingerprint.repeat(16),
                });
            }
            record["prev"] = serde_json::json!(prev);
            prev = record::digest_of(record).expect("a digest");
        }
        for scope in scopes() {
            let held_archive = archive_holding(&key, scope.clone(), "01", "07", records.clone());
            let (verified, _) = verify_archive(held_archive.clone(), &held(&[key.jwk()]))
                .ok()
                .expect("checked");
            assert!(verified, "{scope:?}");
            let read = parse_archive(&serde_json::to_string(&held_archive).expect("JSON"))
                .expect("it reads back");
            assert!(
                read.records[0].get("pseudonyms").is_none(),
                "written before"
            );
            assert_eq!(
                read.records[2]["pseudonyms"]["key_fingerprint"],
                "bb".repeat(16)
            );

            let mut altered = held_archive;
            altered.records[1]["pseudonyms"]["key_fingerprint"] =
                serde_json::json!("cc".repeat(16));
            let (verified, _) = verify_archive(altered, &held(&[key.jwk()]))
                .ok()
                .expect("checked");
            assert!(!verified, "{scope:?}: a fingerprint changed by hand");
        }
    }

    #[test]
    fn a_decision_export_that_cannot_be_read_or_parsed_is_refused() {
        let key = Key::new("k1");
        let root = written("unreadable", &archive(&key, scopes()[0].clone()), &key);
        let refused = verify_file(&globals(&root), "missing.json", &["keys.json".to_string()])
            .expect_err("no such file");
        assert_eq!(refused.status, crate::failure::EXIT_USAGE);
        assert_eq!(
            refused.code,
            permguard_core::codes::client::DECISION_EXPORT_UNREADABLE
        );
        std::fs::write(root.join("garbage.json"), b"{ not an archive").expect("written");
        let refused = verify_file(&globals(&root), "garbage.json", &["keys.json".to_string()])
            .expect_err("not an archive");
        assert_eq!(refused.status, crate::failure::EXIT_USAGE);
        assert_eq!(
            refused.code,
            permguard_core::codes::client::DECISION_EXPORT_MALFORMED
        );
    }

    #[test]
    fn a_decision_export_of_another_format_or_truncated_is_refused() {
        let key = Key::new("k1");
        let mut other = archive(&key, scopes()[0].clone());
        other.format = permguard_core::domains::interface::EVENTS_EXPORT_V1ALPHA1.to_owned();
        let refused = verify_archive(other, &held(&[key.jwk()])).expect_err("another format");
        assert_eq!(refused.status, crate::failure::EXIT_USAGE);
        assert_eq!(
            refused.code,
            permguard_core::codes::client::DECISION_EXPORT_TYPE_UNSUPPORTED
        );
        let mut truncated = archive(&key, scopes()[0].clone());
        truncated.summary.truncated = true;
        let refused = verify_archive(truncated, &held(&[key.jwk()])).expect_err("truncated");
        assert_eq!(
            refused.code,
            permguard_core::codes::client::DECISION_EXPORT_TRUNCATED
        );
        // An archive declaring more records held past it is not whole either (BUG-0377).
        let mut more = archive(&key, scopes()[0].clone());
        more.summary.more = true;
        let refused = verify_archive(more, &held(&[key.jwk()])).expect_err("more held");
        assert_eq!(refused.status, crate::failure::EXIT_USAGE);
        assert_eq!(
            refused.code,
            permguard_core::codes::client::DECISION_EXPORT_TRUNCATED
        );
        let whole = archive(&key, scopes()[0].clone());
        assert!(!whole.summary.more && !whole.summary.truncated);
        assert!(verify_archive(whole, &held(&[key.jwk()])).is_ok_and(|(verified, _)| verified));
    }

    /// BUG-0366: a JSON archive naming a member twice is refused `decision_export_malformed`,
    /// exit 64, naming it, as its YAML form is, rather than verified on the copy read last.
    #[test]
    fn a_decision_export_naming_a_member_twice_is_refused() {
        let key = Key::new("k1");
        let root = written("repeated", &archive(&key, scopes()[0].clone()), &key);
        let text = std::fs::read_to_string(root.join("archive.json")).expect("read");
        assert!(
            verify_file(&globals(&root), "archive.json", &["keys.json".to_string()]).is_ok(),
            "the archive as written verifies"
        );
        let repeated = text.replacen(
            r#""truncated":false"#,
            r#""truncated":true,"truncated":false"#,
            1,
        );
        assert_ne!(repeated, text);
        std::fs::write(root.join("repeated.json"), repeated).expect("written");
        let refused = verify_file(&globals(&root), "repeated.json", &["keys.json".to_string()])
            .expect_err("a member twice");
        assert_eq!(refused.status, crate::failure::EXIT_USAGE);
        assert_eq!(
            refused.code,
            permguard_core::codes::client::DECISION_EXPORT_MALFORMED
        );
        assert!(
            refused.message.contains("summary.truncated"),
            "{}",
            refused.message
        );
    }

    #[test]
    fn the_command_line_names_decisions_verify() {
        use clap::Parser as _;

        let parsed = crate::args::Cli::try_parse_from([
            "permguard",
            "decisions",
            "verify",
            "--file",
            "decisions.json",
            "--keys",
            "keys.json",
        ])
        .expect("parsed");
        assert!(matches!(
            parsed.command,
            Some(crate::args::Command::Decisions {
                action: DecisionsAction::Verify { ref file, ref keys },
            }) if file == "decisions.json" && keys == &["keys.json".to_string()]
        ));
        for missing in [
            vec![
                "permguard",
                "decisions",
                "verify",
                "--file",
                "decisions.json",
            ],
            vec!["permguard", "decisions", "verify", "--keys", "keys.json"],
        ] {
            assert!(crate::args::Cli::try_parse_from(missing).is_err());
        }
    }

    /// After the review: a stream archive relabelled to another producer or instance does not
    /// verify, and a tenant archive's decisions name one ledger, the bound one when it is bound
    /// by names.
    #[test]
    fn an_archive_bound_to_another_scope_does_not_verify() {
        let key = Key::new("k1");
        let mut relabelled = archive(&key, scopes()[0].clone());
        relabelled.scope_binding = DecisionArchiveScope::Stream {
            tenant: "application".to_owned(),
            pdp: "02".repeat(16),
            instance: "07".repeat(16),
        };
        assert!(
            !verify_archive(relabelled, &held(&[key.jwk()]))
                .ok()
                .expect("checked")
                .0
        );

        let decision = |zone: &str, ledger: &str| serde_json::json!({"kind": "decision", "store": {"zone": zone, "ledger": ledger}});
        let tenant = |zone: &str, ledger: &str| DecisionArchiveScope::Tenant {
            tenant: "application".to_owned(),
            zone: zone.to_owned(),
            ledger: ledger.to_owned(),
        };
        let held = [decision("acme", "main"), decision("acme", "main")];
        let none = std::collections::BTreeSet::new();
        assert!(bound(&tenant("acme", "main"), &held, &none).is_ok());
        assert!(
            bound(&tenant("other", "main"), &held, &none).is_err(),
            "relabelled"
        );
        assert!(
            bound(&tenant("acme", "audit"), &held, &none).is_err(),
            "relabelled"
        );
        let two = bound(
            &tenant("acme", "main"),
            &[decision("acme", "main"), decision("other", "main")],
            &none,
        )
        .expect_err("two tenants in one view");
        assert!(
            two.contains("acme/main") && two.contains("other/main"),
            "{two}"
        );

        // BUG-0142: a binding by ids is checked against the ledger the proving batches sign.
        let (zone, ledger) = (
            "00000000-0000-4000-8000-000000000001",
            "00000000-0000-4000-8000-000000000002",
        );
        let signed = |zone: &str, ledger: &str| {
            [format!(
                "plane/data/tenant/application/profile/native/zone/{zone}/ledger/{ledger}"
            )]
            .into_iter()
            .collect::<std::collections::BTreeSet<_>>()
        };
        let other = "00000000-0000-4000-8000-000000000009";
        assert!(bound(&tenant(zone, ledger), &held, &signed(zone, ledger)).is_ok());
        let refused = bound(&tenant(zone, ledger), &held, &signed(zone, other))
            .expect_err("another ledger's batches");
        assert!(
            refused.contains(other),
            "the refusal names what was signed: {refused}"
        );
        assert!(
            bound(&tenant(zone, "main"), &held, &signed(other, ledger)).is_err(),
            "a mix of id and name: the id is checked against the batch"
        );
        assert!(
            bound(&tenant("acme", ledger), &held, &signed(zone, ledger)).is_ok(),
            "a mix of name and id, both holding"
        );
        assert!(
            bound(&tenant(zone, ledger), &held, &none).is_err(),
            "bound by ids with no batch naming the ledger"
        );
        let mut both = signed(zone, ledger);
        both.extend(signed(zone, other));
        assert!(
            bound(&tenant("acme", "main"), &held, &both).is_err(),
            "batches of two ledgers in one tenant view"
        );
        // A marker carries no tenant: it is bound through the batch that proved it.
        let marker = [serde_json::json!({"kind": "marker"})];
        assert!(bound(&tenant(zone, ledger), &marker, &signed(zone, other)).is_err());
        assert!(bound(&tenant(zone, ledger), &marker, &signed(zone, ledger)).is_ok());
        // Bound by name, markers alone: nothing ties the name to the ledger their batch signs
        // (BUG-0142), whichever ledger it is.
        for signing in [signed(zone, other), signed(zone, ledger)] {
            let refused = bound(&tenant("acme", "main-ledger"), &marker, &signing)
                .expect_err("markers alone under a name");
            assert!(refused.contains("by name"), "{refused}");
        }
        assert!(
            bound(&tenant("acme", ledger), &marker, &signed(zone, ledger)).is_err(),
            "a mix of name and id names a name too"
        );
        // A decision of the named ledger beside the marker ties them: one ledger signed.
        let mixed = [
            decision("acme", "main-ledger"),
            serde_json::json!({"kind": "marker"}),
        ];
        assert!(
            bound(
                &tenant("acme", "main-ledger"),
                &mixed,
                &signed(zone, ledger)
            )
            .is_ok()
        );
    }

    /// After the review: a stream archive holds whole batches, so a record removed from either
    /// end does not verify.
    #[test]
    fn a_record_removed_from_either_end_of_a_stream_archive_does_not_verify() {
        let key = Key::new("k1");
        let stream = scopes()[0].clone();
        let mut tail = archive(&key, stream.clone());
        tail.records.pop();
        assert!(
            !verify_archive(tail, &held(&[key.jwk()]))
                .ok()
                .expect("checked")
                .0
        );
        let mut head = archive(&key, stream);
        head.records.remove(0);
        assert!(
            !verify_archive(head, &held(&[key.jwk()]))
                .ok()
                .expect("checked")
                .0
        );
    }

    /// After the review: a tenant archive spanning two runs, each starting at 1, pairs each
    /// record with its own path, by sequence and leaf.
    #[test]
    fn a_tenant_archive_of_two_runs_verifies() {
        let key = Key::new("k1");
        let tenant = scopes()[1].clone();
        let mut both = archive_of(&key, tenant.clone(), "07");
        let other = archive_of(&key, tenant, "08");
        both.records.extend(other.records);
        both.envelopes.extend(other.envelopes);
        both.inclusion.extend(other.inclusion);
        let (verified, report) = verify_archive(both, &held(&[key.jwk()]))
            .ok()
            .expect("checked");
        assert!(verified, "{:?}", report.verified);
        assert_eq!(report.verified.and_then(|held| held.included), Some(6));
    }

    /// F-07: a tenant export holding the decisions of two producers, each sealing under its own
    /// key, verifies with the coordinator's key set as it is published, both keys in one JWKS,
    /// with nothing merged by hand; the set without one producer's key does not verify.
    #[test]
    fn a_tenant_archive_of_two_producers_verifies_with_the_coordinators_key_set() {
        let (first, second) = (Key::new("k1"), Key::new("k2"));
        let tenant = scopes()[1].clone();
        let mut both = archive_by(&first, tenant.clone(), "01", "07");
        let other = archive_by(&second, tenant, "02", "08");
        both.records.extend(other.records);
        both.envelopes.extend(other.envelopes);
        both.inclusion.extend(other.inclusion);

        let root = written("two-producers", &both, &first);
        std::fs::write(
            root.join("keys.json"),
            serde_json::to_vec(&serde_json::json!({"keys": [first.jwk(), second.jwk()]}))
                .expect("JSON"),
        )
        .expect("written");
        assert!(
            verify_file(&globals(&root), "archive.json", &["keys.json".to_string()]).is_ok(),
            "one key set verifies both producers"
        );
        let (verified, report) = verify_archive(both.clone(), &held(&[first.jwk(), second.jwk()]))
            .ok()
            .expect("checked");
        assert!(verified, "{:?}", report.verified);
        assert_eq!(report.verified.and_then(|held| held.included), Some(6));

        let (verified, _) = verify_archive(both.clone(), &held(&[first.jwk()]))
            .ok()
            .expect("checked");
        assert!(
            !verified,
            "the second producer's batch is not signed by the set given"
        );
        let refused = verify_file(
            &globals(&written("one-producer", &both, &first)),
            "archive.json",
            &["keys.json".to_string()],
        )
        .expect_err("a producer's key missing from the set");
        assert_eq!(refused.status, crate::failure::EXIT_NOT_READY);
        assert_eq!(
            refused.code,
            permguard_core::codes::client::DECISIONS_UNVERIFIED
        );
    }

    /// BUG-0038, BUG-0165: `--keys` repeats, one file a producer, and a file may be the `keys
    /// export` of a ring whose key that signed is now only retained: the archive verifies with
    /// nothing merged by hand, and without one producer's file it does not, exit 2.
    #[test]
    fn repeated_key_files_and_a_retained_key_verify_a_tenant_archive() {
        let (first, second) = (Key::new("k1"), Key::new("k2"));
        let tenant = scopes()[1].clone();
        let mut both = archive_by(&first, tenant.clone(), "01", "07");
        let other = archive_by(&second, tenant, "02", "08");
        both.records.extend(other.records);
        both.envelopes.extend(other.envelopes);
        both.inclusion.extend(other.inclusion);
        let root = written("repeated-keys", &both, &first);
        let ring = permguard_host::keys::ring::testing::DATA_ATTEST;
        std::fs::write(
            root.join("first.json"),
            serde_json::to_vec(&serde_json::json!({
                "ring": ring,
                "keys": [],
                "retained": [{"state": "retired", "jwk": first.jwk()}],
                "revoked": [],
            }))
            .expect("JSON"),
        )
        .expect("written");
        std::fs::write(
            root.join("second.json"),
            serde_json::to_vec(&serde_json::json!([second.jwk()])).expect("JSON"),
        )
        .expect("written");
        let files = ["first.json".to_owned(), "second.json".to_owned()];
        assert!(verify_file(&globals(&root), "archive.json", &files).is_ok());
        let refused = verify_file(&globals(&root), "archive.json", &files[..1])
            .expect_err("the second producer's keys not given");
        assert_eq!(refused.status, crate::failure::EXIT_NOT_READY);
        let document = crate::key_documents::read(&globals(&root), &files[..1])
            .ok()
            .flatten()
            .expect("a document");
        let (verified, report) = verify_archive(both, &document).ok().expect("checked");
        assert!(!verified);
        let checked = report.verified.expect("verified");
        assert_eq!(checked.signatures_unkeyed, 1, "{checked:?}");
        assert_eq!(checked.signatures_failed, 0, "not a failed signature");
        assert!(!checked.holds());
    }

    /// BUG-0165, BUG-0166: a batch its key signed before the key's `compromised_at` verifies,
    /// with the revocation said; one signed at or after it does not, and is named by the revoked
    /// key, its revocation and its compromise, never as an anonymous signature failure.
    #[test]
    fn a_batch_signed_after_its_keys_compromise_does_not_verify() {
        let key = Key::new("k1");
        let archive = archive_of(&key, scopes()[1].clone(), "07");
        let signed = permguard_core::time::from_rfc3339("2026-10-19T10:00:00Z").expect("a time");
        let root = written("compromised", &archive, &key);
        let revoked = |compromised_at: i64| {
            std::fs::write(
                root.join("keys.json"),
                serde_json::to_vec(&serde_json::json!({
                    "ring": permguard_host::keys::ring::testing::DATA_ATTEST,
                    "keys": [],
                    "retained": [{"state": "revoked", "jwk": key.jwk()}],
                    "revoked": [{
                        "kid": "k1",
                        "at": signed + 7200,
                        "reason": "test compromise",
                        "compromised_at": compromised_at,
                    }],
                }))
                .expect("JSON"),
            )
            .expect("written");
            crate::key_documents::read(&globals(&root), &["keys.json".to_owned()])
                .ok()
                .flatten()
                .expect("a document")
        };
        let files = ["keys.json".to_owned()];

        let document = revoked(signed + 60);
        assert!(verify_file(&globals(&root), "archive.json", &files).is_ok());
        let (verified, report) = verify_archive(archive.clone(), &document)
            .ok()
            .expect("checked");
        assert!(verified);
        let checked = report.verified.expect("verified");
        assert!(
            checked.notes.iter().any(|note| note.contains("`k1`")
                && note.contains("compromised since")
                && note.contains("it stands")),
            "{checked:?}"
        );

        let document = revoked(signed - 60);
        let refused = verify_file(&globals(&root), "archive.json", &files)
            .expect_err("signed after the compromise");
        assert_eq!(refused.status, crate::failure::EXIT_NOT_READY);
        let (verified, report) = verify_archive(archive, &document).ok().expect("checked");
        assert!(!verified);
        let checked = report.verified.expect("verified");
        assert_eq!(checked.signatures_failed, 0, "not an anonymous failure");
        assert_eq!(checked.compromised.len(), 1, "{checked:?}");
        assert!(
            checked.compromised[0].contains("`k1`")
                && checked.compromised[0].contains("revoked at")
                && checked.compromised[0].contains("compromised since"),
            "{checked:?}"
        );
        assert!(
            checked
                .refused
                .iter()
                .all(|why| why.contains("revoked, after its compromise")),
            "{checked:?}"
        );
    }

    /// After the review: an export always carries its proofs, and is truncated only when it
    /// stopped at its own page bound with more of its snapshot to read.
    #[test]
    fn an_export_carries_its_proofs_and_says_when_it_is_truncated() {
        use clap::Parser as _;

        let parsed =
            crate::args::Cli::try_parse_from(["permguard", "decisions", "export"]).expect("parsed");
        let Some(crate::args::Command::Decisions {
            action: DecisionsAction::Export(query),
        }) = parsed.command
        else {
            panic!("an export");
        };
        assert!(!query.verify);
        assert!(proofs_asked(&query, true), "an export");
        assert!(!proofs_asked(&query, false), "a list that does not verify");
        assert!(export_truncated(true, MAX_PAGES, true));
        assert!(
            !export_truncated(true, MAX_PAGES, false),
            "the snapshot ended"
        );
        assert!(
            !export_truncated(true, MAX_PAGES - 1, true),
            "the bound not reached"
        );
        assert!(!export_truncated(false, MAX_PAGES, true), "not an export");
    }
}

#[cfg(test)]
mod instances {
    //! BUG-0040: a producer named alone reads its only instance; with several, or none, the
    //! refusal says which, case aside.

    use super::*;

    #[test]
    fn a_producer_named_alone_reads_its_only_instance_or_names_them() {
        let run = |producer: &str, run: &str| permguard_host::api::streams::ConsumerRun {
            producer: producer.to_owned(),
            run: run.to_owned(),
            acked: 1,
            oldest_retained: 1,
        };
        let one = [run("aa", "01"), run("aa", "01"), run("bb", "02")];
        assert_eq!(pick_instance("AA", &one).as_deref(), Ok("01"));
        let several = [run("aa", "01"), run("aa", "03"), run("bb", "02")];
        assert_eq!(
            pick_instance("aa", &several),
            Err("it has several, 01, 03".to_owned())
        );
        assert_eq!(
            pick_instance("cc", &several),
            Err("the Host holds no run of it".to_owned())
        );
    }
}

#[cfg(test)]
mod recovery {
    //! How a followed tail weighs a failed read (BUG-0465, BUG-0467).

    use super::*;

    fn refused(class: &str, code: &str) -> ReadError {
        ReadError::Refused {
            class: class.to_owned(),
            code: code.to_owned(),
            detail: format!("{code} refused"),
        }
    }

    /// BUG-0465: a surface that says it cannot serve now is read again whatever its code, and an
    /// intermediary's `5xx` or `429`, read as the surface away, too; a refusal of what was asked
    /// is not.
    #[test]
    fn a_surface_that_cannot_serve_now_is_read_again_whatever_its_code() {
        for waited in [
            refused("unavailable", "plane_not_ready"),
            refused("unavailable", "store_unavailable"),
            refused("unavailable", permguard_core::codes::common::UNAVAILABLE),
            ReadError::Unavailable("status 502: bad gateway".to_owned()),
            ReadError::Unavailable("status 429: too many requests".to_owned()),
        ] {
            assert!(
                matches!(failed_of(&waited), Failed::Unreachable(_)),
                "{waited}"
            );
        }
        for ended in [
            refused("not_found", "scope_unknown"),
            refused("validation", "offset_invalid"),
            refused("", permguard_core::codes::client::HTTP_STATUS),
        ] {
            assert!(matches!(failed_of(&ended), Failed::Other), "{ended}");
        }
        assert!(matches!(
            failed_of(&refused("", permguard_core::codes::common::UNAUTHENTICATED)),
            Failed::TokenRefused
        ));
    }

    /// BUG-0467: a token this run did not obtain, a token file's, has no other: its refusal ends
    /// a followed tail at once rather than sending it again. A tail not followed ends on every
    /// failure, as before.
    #[test]
    fn a_refused_token_file_ends_a_followed_tail() {
        let globals = <crate::args::Cli as clap::Parser>::try_parse_from(["permguard", "version"])
            .expect("parsed")
            .globals;
        assert!(
            !crate::client_token::sent_obtained(),
            "no client token here"
        );
        let mut recovery = Recovery::new();
        assert!(
            recovery
                .after(&globals, true, Failed::TokenRefused)
                .is_none()
        );
        assert!(
            recovery
                .after(&globals, false, Failed::Unreachable("away"))
                .is_none()
        );
        assert!(matches!(
            recovery.after(&globals, true, Failed::Unreachable("away")),
            Some(Resume::Wait(_))
        ));
    }
}
