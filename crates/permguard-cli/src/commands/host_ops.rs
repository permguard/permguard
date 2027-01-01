// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! `permguard host keys`, `host audit`, `host config`, `host status` and `host plans` (TC-2):
//! the Operations API's key rings, audit trails, configuration, lifecycle and plans, each one
//! call of the Host facade over REST or gRPC, printed as the Host answers it.
//!
//! A two-step change writes its plan to a new owner-only file and runs from it, as
//! `iam grants revoke` does. A bundle or an export walks every page at the frontier its first
//! page fixed and writes them to a new owner-only file, never one that exists.

use std::process::ExitCode;

use permguard_client::host::Operations;
use permguard_core::codes;
use permguard_core::identifier::Uuid;
use permguard_host_core::operations::host::{
    ApprovePlan, AuditCheckpointQuery, AuditExportQuery, AuditQuery, KeyBundleQuery, PlanKeyRevoke,
    RotateRing, RunKeyRevoke,
};
use serde::Serialize;

use super::host::{Reserved, idempotency, online_host_about, read_json, render_json, rooted_file};
use crate::args::{
    AuditAction, BundleAction, Globals, HostConfigAction, KeyRevokeAction, KeysAction, PlansAction,
};
use crate::failure::Failure;
use crate::trace::Trace;

/// The most pages one bundle or export walks: far past any bundle or trail page count, so a
/// Host that never stops answering a cursor cannot keep the command running.
const MAX_PAGES: usize = 100_000;

fn failed(failure: permguard_client::Failure) -> Failure {
    Failure::from_client(&failure)
}

/// Seconds since the epoch of an instant the argument parser already read as RFC 3339.
fn seconds(instant: Option<String>) -> Result<Option<u64>, Failure> {
    instant
        .map(|text| {
            permguard_core::time::from_rfc3339(&text)
                .and_then(|seconds| u64::try_from(seconds).ok())
                .ok_or_else(|| Failure::usage(format!("`{text}` is before the epoch")))
        })
        .transpose()
}

/// Claims the new owner-only `out`, rooted at the workdir, before the Host is asked.
fn reserve(globals: &Globals, out: &std::path::Path) -> Result<Reserved, Failure> {
    Reserved::claim(&rooted_file(globals, out))
}

/// Fills `reserved` with `value` as pretty JSON.
fn fill(reserved: Reserved, value: &impl Serialize) -> Result<(), Failure> {
    reserved.fill(&serde_json::to_vec_pretty(value).map_err(Failure::internal)?)
}

/// What `host keys show` prints: the published set as a peer reads it, and beside it, never in
/// it, where each key stands (BUG-0439).
#[derive(Serialize)]
struct RingShown {
    #[serde(flatten)]
    published: permguard_host_core::operations::host::RingView,
    /// `null` when the caller holds no `keys.read`.
    states: Option<permguard_host_core::operations::host::RingKeyStates>,
}

/// `permguard host keys …`.
pub(super) fn keys(
    globals: &Globals,
    about: &super::host::About,
    action: KeysAction,
    trace: &Trace,
) -> Result<ExitCode, Failure> {
    let host = online_host_about(globals, trace, about.resource())?;
    match action {
        KeysAction::List => render_json(&host.rings().map_err(failed)?, globals, trace)?,
        KeysAction::Show { ring } => {
            let published = host.ring(&ring).map_err(failed)?;
            // Each key's state is the operator's view, under `keys.read`, beside the published
            // set a peer reads without a grant (BUG-0439): a caller refused it still sees the set.
            let states = match host.ring_key_states(&ring) {
                Ok(states) => Some(states),
                Err(refused)
                    if [codes::common::UNAUTHENTICATED, codes::common::FORBIDDEN]
                        .contains(&refused.reason.as_str()) =>
                {
                    crate::trace::warn(format!(
                        "the state of each key needs `keys.read` on the Host: {refused}"
                    ));
                    None
                }
                Err(failure) => return Err(failed(failure)),
            };
            render_json(&RingShown { published, states }, globals, trace)?
        }
        KeysAction::Rotate {
            ring,
            expected_epoch,
        } => {
            let rotated = host
                .rotate_ring(
                    &ring,
                    &RotateRing {
                        idempotency: idempotency(),
                        expected_epoch,
                    },
                )
                .map_err(failed)?;
            render_json(&rotated, globals, trace)?;
        }
        KeysAction::Revoke { action } => match action {
            KeyRevokeAction::Plan {
                ring,
                kid,
                reason,
                compromised_at,
                expected_epoch,
                out,
            } => {
                let reserved = reserve(globals, &out)?;
                let planned = host
                    .plan_key_revoke(
                        &ring,
                        &PlanKeyRevoke {
                            idempotency: idempotency(),
                            kid,
                            reason,
                            compromised_at,
                            expected_epoch,
                        },
                    )
                    .map_err(failed)?;
                fill(reserved, &planned)?;
                render_json(&planned, globals, trace)?;
            }
            KeyRevokeAction::Run { ring, confirm_file } => {
                let plan: permguard_host_core::operations::host::Planned =
                    read_json(&rooted_file(globals, &confirm_file), "key revocation plan")?;
                let revoked = host
                    .run_key_revoke(
                        &ring,
                        &RunKeyRevoke {
                            idempotency: idempotency(),
                            receipt: plan.receipt,
                        },
                    )
                    .map_err(failed)?;
                render_json(&revoked, globals, trace)?;
            }
        },
        KeysAction::Bundle {
            action: BundleAction::Export { resource, out },
        } => {
            let reserved = reserve(globals, &out)?;
            let bundle = bundle(host.as_ref(), &resource)?;
            fill(reserved, &bundle)?;
            render_json(
                &BundleWritten {
                    resource: bundle.resource,
                    bundle_digest: bundle.bundle_digest,
                    items: bundle.items.len(),
                    out: rooted_file(globals, &out).display().to_string(),
                },
                globals,
                trace,
            )?;
        }
    }
    Ok(ExitCode::SUCCESS)
}

/// A verification bundle as a file holds it: what `bundle export` writes and `ledgers import
/// --bundle` reads, one shape for both (after the TC-2 review). A file of the manifest and the
/// items alone, as WP-7.10 documented it, still reads.
#[derive(Debug, Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct BundleFile {
    #[serde(default)]
    pub resource: String,
    pub manifest: String,
    #[serde(default)]
    pub bundle_digest: String,
    pub items: Vec<String>,
}

/// What `bundle export` prints once the file is written.
#[derive(Debug, Serialize)]
struct BundleWritten {
    resource: String,
    bundle_digest: String,
    items: usize,
    out: String,
}

/// Every page of `resource`'s bundle at the frontier its first page fixed.
fn bundle(host: &dyn Operations, resource: &str) -> Result<BundleFile, Failure> {
    let first = host
        .key_bundle(&KeyBundleQuery {
            resource: resource.to_owned(),
            limit: Some(500),
            ..KeyBundleQuery::default()
        })
        .map_err(failed)?;
    let mut items = first.items;
    let mut cursor = first.next_cursor;
    let mut pages = 1;
    while let Some(next) = cursor {
        pages += 1;
        if pages > MAX_PAGES {
            return Err(Failure::unavailable(
                "the Host kept answering the bundle's cursor: nothing was written",
            ));
        }
        let page = host
            .key_bundle(&KeyBundleQuery {
                resource: resource.to_owned(),
                frontier: Some(first.manifest.clone()),
                cursor: Some(next),
                limit: Some(500),
            })
            .map_err(failed)?;
        if page.manifest != first.manifest || page.bundle_digest != first.bundle_digest {
            return Err(Failure::unavailable(
                "a later page of the bundle answered another frontier: nothing was written",
            ));
        }
        items.extend(page.items);
        cursor = page.next_cursor;
    }
    if u64::try_from(items.len()).ok() != Some(first.total) {
        return Err(Failure::unavailable(format!(
            "the bundle counts {} items and its pages carried {}: nothing was written",
            first.total,
            items.len()
        )));
    }
    Ok(BundleFile {
        resource: first.resource,
        manifest: first.manifest,
        bundle_digest: first.bundle_digest,
        items,
    })
}

/// An audit export as a file holds it: every page at one frontier, as the Host answered them.
#[derive(Debug, Serialize)]
struct AuditExportFile {
    class: String,
    resource: String,
    frontier: u64,
    pages: Vec<permguard_host_core::operations::host::AuditExportPage>,
}

/// What `audit export` prints once the file is written.
#[derive(Debug, Serialize)]
struct ExportWritten {
    class: String,
    resource: String,
    frontier: u64,
    records: usize,
    out: String,
}

/// `permguard host audit …`.
pub(super) fn audit(
    globals: &Globals,
    about: &super::host::About,
    action: AuditAction,
    trace: &Trace,
) -> Result<ExitCode, Failure> {
    let host = online_host_about(globals, trace, about.resource())?;
    match action {
        AuditAction::Query {
            class,
            resource,
            from,
            to,
            cursor,
            limit,
        } => {
            let page = host
                .audit_records(
                    &class,
                    &AuditQuery {
                        resource,
                        from: seconds(from)?,
                        to: seconds(to)?,
                        cursor,
                        limit,
                        malformed: None,
                    },
                )
                .map_err(failed)?;
            render_json(&page, globals, trace)?;
        }
        AuditAction::Checkpoints {
            class,
            resource,
            period,
            out,
        } => {
            let held = host
                .audit_checkpoints(&class, &AuditCheckpointQuery { resource, period })
                .map_err(failed)?;
            if let Some(out) = out {
                write_checkpoints(globals, &out, &held)?;
            }
            render_json(&held, globals, trace)?;
        }
        AuditAction::Checkpoint {
            class,
            resource,
            out,
        } => {
            let reserved = out
                .as_deref()
                .map(|out| reserve(globals, out))
                .transpose()?;
            let taken = host
                .audit_checkpoint(
                    &class,
                    &permguard_host_core::operations::host::AuditCheckpointRequest { resource },
                )
                .map_err(failed)?;
            if let Some(reserved) = reserved {
                let checkpoint = taken.checkpoint.as_ref().ok_or_else(|| {
                    Failure::usage(format!(
                        "the trail `{}:{}` holds no record: there is no checkpoint to write",
                        taken.class, taken.resource
                    ))
                })?;
                let envelope = base64::Engine::decode(
                    &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                    &checkpoint.envelope,
                )
                .map_err(Failure::internal)?;
                reserved.fill(&envelope)?;
            }
            render_json(&taken, globals, trace)?;
        }
        AuditAction::Export {
            class,
            resource,
            frontier,
            out,
        } => {
            let reserved = reserve(globals, &out)?;
            let export = audit_export(host.as_ref(), &class, &resource, frontier)?;
            fill(reserved, &export)?;
            render_json(
                &ExportWritten {
                    records: export.pages.iter().map(|page| page.records.len()).sum(),
                    class: export.class,
                    resource: export.resource,
                    frontier: export.frontier,
                    out: rooted_file(globals, &out).display().to_string(),
                },
                globals,
                trace,
            )?;
        }
        // Offline, on the backend's own stores: `host` dispatches it before any listener opens.
        AuditAction::Copy { .. } => {
            return Err(Failure::usage(
                "`host audit copy` reads the backend offline, through no Operations API (`admin`)",
            ));
        }
    }
    Ok(ExitCode::SUCCESS)
}

/// Every page of a trail's export at the frontier its first page fixed.
fn audit_export(
    host: &dyn Operations,
    class: &str,
    resource: &str,
    frontier: Option<u64>,
) -> Result<AuditExportFile, Failure> {
    let first = host
        .audit_export(
            class,
            &AuditExportQuery {
                resource: resource.to_owned(),
                frontier,
                cursor: None,
                limit: Some(1000),
                malformed: None,
            },
        )
        .map_err(failed)?;
    let frontier = first.frontier;
    let mut cursor = first.next_cursor.clone();
    let mut pages = vec![first];
    while let Some(next) = cursor {
        if pages.len() >= MAX_PAGES {
            return Err(Failure::unavailable(
                "the Host kept answering the export's cursor: nothing was written",
            ));
        }
        let page = host
            .audit_export(
                class,
                &AuditExportQuery {
                    resource: resource.to_owned(),
                    frontier: Some(frontier),
                    cursor: Some(next),
                    limit: Some(1000),
                    malformed: None,
                },
            )
            .map_err(failed)?;
        if page.frontier != frontier {
            return Err(Failure::unavailable(
                "a later page of the export answered another frontier: nothing was written",
            ));
        }
        cursor = page.next_cursor.clone();
        pages.push(page);
    }
    Ok(AuditExportFile {
        class: class.to_owned(),
        resource: resource.to_owned(),
        frontier,
        pages,
    })
}

/// `permguard host config …`.
pub(super) fn config(
    globals: &Globals,
    about: &super::host::About,
    action: HostConfigAction,
    trace: &Trace,
) -> Result<ExitCode, Failure> {
    let host = online_host_about(globals, trace, about.resource())?;
    match action {
        HostConfigAction::Show { effective: _ } => {
            render_json(&host.effective_config().map_err(failed)?, globals, trace)?;
        }
    }
    Ok(ExitCode::SUCCESS)
}

/// `permguard host status`.
pub(super) fn status(
    globals: &Globals,
    about: &super::host::About,
    trace: &Trace,
) -> Result<ExitCode, Failure> {
    let host = online_host_about(globals, trace, about.resource())?;
    render_json(&host.status().map_err(failed)?, globals, trace)?;
    Ok(ExitCode::SUCCESS)
}

/// `permguard host credential show` (`req1-iam-community.md` Run a Plane with its credential):
/// each space's credential, the Host's first, as a table, or whole as JSON or YAML.
pub(super) fn credentials(
    globals: &Globals,
    about: &super::host::About,
    trace: &Trace,
) -> Result<ExitCode, Failure> {
    let host = online_host_about(globals, trace, about.resource())?;
    let listed = host.credentials().map_err(failed)?;
    crate::session::render(&CredentialsReport(listed), globals.output, trace)?;
    Ok(ExitCode::SUCCESS)
}

/// What `host credential show` prints.
#[derive(Debug, serde::Serialize)]
#[serde(transparent)]
struct CredentialsReport(permguard_host_core::operations::host::CredentialsView);

impl crate::output::Report for CredentialsReport {
    fn render_terminal(&self, out: &mut dyn std::io::Write) -> std::io::Result<()> {
        let rows: Vec<[String; 6]> = self
            .0
            .credentials
            .iter()
            .map(|held| {
                let or_dash = |value: &Option<String>| value.clone().unwrap_or_else(|| "-".into());
                let kind = match (&held.key, &held.spiffe_id) {
                    (Some(key), _) if key != "file" => format!("{} ({key})", held.kind),
                    (_, Some(id)) => format!("{} ({id})", held.kind),
                    _ => held.kind.clone(),
                };
                [
                    held.space.clone(),
                    held.identifier.clone(),
                    kind,
                    or_dash(&held.issuer),
                    or_dash(&held.expires),
                    or_dash(&held.x5t_s256),
                ]
            })
            .collect();
        let header = [
            "SPACE",
            "IDENTIFIER",
            "KIND",
            "ISSUER",
            "EXPIRES",
            "X5T#S256",
        ];
        let widths: Vec<usize> = (0..header.len())
            .map(|column| {
                rows.iter()
                    .map(|row| row[column].chars().count())
                    .chain([header[column].len()])
                    .max()
                    .unwrap_or_default()
            })
            .collect();
        let line = |cells: Vec<String>| {
            let last = cells.len() - 1;
            cells
                .into_iter()
                .enumerate()
                .map(|(column, cell)| {
                    if column == last {
                        cell
                    } else {
                        format!("{cell:<width$}", width = widths[column])
                    }
                })
                .collect::<Vec<_>>()
                .join("  ")
        };
        writeln!(
            out,
            "{}",
            line(header.iter().map(|title| (*title).to_owned()).collect())
        )?;
        for row in rows {
            writeln!(
                out,
                "{}",
                line(
                    row.iter()
                        .map(|cell| crate::output::printable(cell).into_owned())
                        .collect()
                )
            )?;
        }
        Ok(())
    }
}

/// `permguard host plans …`.
pub(super) fn plans(
    globals: &Globals,
    about: &super::host::About,
    action: PlansAction,
    trace: &Trace,
) -> Result<ExitCode, Failure> {
    let host = online_host_about(globals, trace, about.resource())?;
    match action {
        PlansAction::List { status } => {
            render_json(
                &host.plans(status.as_deref()).map_err(failed)?,
                globals,
                trace,
            )?;
        }
        PlansAction::Approve { plan_id } => {
            let approved = host
                .approve_plan(
                    &plan_id,
                    &ApprovePlan {
                        idempotency: idempotency(),
                    },
                )
                .map_err(failed)?;
            render_json(&approved, globals, trace)?;
        }
    }
    Ok(ExitCode::SUCCESS)
}

/// `permguard host authority trust --host --identity` (`req1-iam-community.md` Who the server is):
/// one command. The Host named by `--host`, the one reached, plans the trust of the Authority
/// Plane's Host identity and runs the plan at once when it needs no approval. Under
/// `operations.dual_control` the plan waits, at most `--wait` and never past its expiry, until
/// another operator approves it (`host plans approve`); interrupted or out of time, the same
/// command finds the caller's own pending plan of that identity and resumes it, never plans again.
pub(super) fn authority(
    globals: &Globals,
    about: &super::host::About,
    action: crate::args::HostAuthorityAction,
    trace: &Trace,
) -> Result<ExitCode, Failure> {
    use crate::args::HostAuthorityAction;
    use permguard_host_core::operations::host::PlanAuthorityTrust;

    let HostAuthorityAction::Trust {
        identity,
        reason,
        wait,
    } = action;
    permguard_host::authz::authority::check_fingerprint(&identity).map_err(Failure::usage)?;
    // The token is asked for the Host `--host` names, the destination whose trust changes.
    let named = about.host.as_ref().ok_or_else(|| {
        Failure::usage(
            "`host authority trust` changes the trust of one Host: name it with --host \
             <identifier>, permguard://<org>/<partition>/<region>/platform/host/<host_id>",
        )
    })?;
    let host = super::host::online_host_toward(globals, trace, named)?;
    the_host_named(host.as_ref(), named)?;
    let deadline = std::time::Instant::now() + wait;
    let mut plan = match own_trust_plan(host.as_ref(), &identity)? {
        Some(held) => {
            trace.say(format!("resuming the plan {} of {identity}", held.plan_id));
            held
        }
        None => {
            let planned = host
                .plan_authority_trust(&PlanAuthorityTrust {
                    idempotency: idempotency(),
                    identity: identity.clone(),
                    reason,
                })
                .map_err(failed)?;
            trace.say(format!("planned {}", planned.plan_id));
            if planned.approvals_required == 0 {
                return run_trust(host.as_ref(), planned.receipt, globals, trace);
            }
            own_trust_plan(host.as_ref(), &identity)?.ok_or_else(|| {
                Failure::internal(format!(
                    "the plan {} the Host answered is not among its plans",
                    planned.plan_id
                ))
            })?
        }
    };
    let mut said = false;
    loop {
        match plan.status.as_str() {
            "ready" => return run_trust(host.as_ref(), plan.receipt, globals, trace),
            "pending" => {}
            other => {
                return Err(Failure::usage(format!(
                    "the plan {} is {other}: run the command again to plan anew",
                    plan.plan_id
                )));
            }
        }
        if !said {
            crate::trace::warn(format!(
                "the trust of {identity} is planned as {plan}, under dual control: another \
                 operator holding identity.admin approves it with `permguard host plans approve \
                 {plan}`; waiting until {expires} at most",
                plan = plan.plan_id,
                expires = plan.expires
            ));
            said = true;
        }
        let now = std::time::Instant::now();
        if now >= deadline {
            return Err(Failure::unavailable(format!(
                "the plan {} is not approved yet: nothing was trusted; once another operator \
                 approves it (`permguard host plans approve {}`), run the same command again, \
                 which resumes it",
                plan.plan_id, plan.plan_id
            ))
            .named("conflict", codes::host::PLAN_APPROVALS_MISSING));
        }
        std::thread::sleep(APPROVAL_POLL.min(deadline - now));
        plan = own_trust_plan(host.as_ref(), &identity)?.ok_or_else(|| {
            Failure::usage(format!(
                "the plan {} is no longer pending: run the command again to plan anew",
                plan.plan_id
            ))
        })?;
    }
}

/// How often a plan under dual control is read again while its approval is awaited.
const APPROVAL_POLL: std::time::Duration = std::time::Duration::from_secs(2);

/// The caller's own plan, pending or ready, to trust `identity`: the one whose receipt the Host
/// shows, which it shows its planner alone.
fn own_trust_plan(
    host: &dyn permguard_client::host::Host,
    identity: &str,
) -> Result<Option<permguard_host_core::operations::host::PlanView>, Failure> {
    Ok(host
        .plans(None)
        .map_err(failed)?
        .plans
        .into_iter()
        .find(|plan| {
            plan.operation == permguard_host::operations::plan::AUTHORITY_TRUST
                && plan.target == identity
                && matches!(plan.status.as_str(), "pending" | "ready")
                && !plan.receipt.is_empty()
        }))
}

/// Runs the plan whose receipt is `receipt`: the trust takes effect.
fn run_trust(
    host: &dyn permguard_client::host::Host,
    receipt: String,
    globals: &Globals,
    trace: &Trace,
) -> Result<ExitCode, Failure> {
    let trusted = host
        .run_authority_trust(&permguard_host_core::operations::host::RunAuthorityTrust {
            idempotency: idempotency(),
            receipt,
        })
        .map_err(failed)?;
    render_json(&trusted, globals, trace)?;
    Ok(ExitCode::SUCCESS)
}

/// Refuses to go on unless `host` is the Host `named`: a `host` identifier whose name, its
/// `host_id`, is the one the Host reached answers with.
fn the_host_named(
    host: &dyn permguard_client::host::Host,
    named: &permguard_core::identifier::PermguardId,
) -> Result<(), Failure> {
    let reached = host.identity().map_err(failed)?.host_id.hyphenated();
    if named.name().map(|name| name.as_str()) != Some(reached.as_str()) {
        return Err(Failure::usage(format!(
            "the Host reached is `{reached}`, not the one --host names, `{named}`: nothing was \
             sent"
        )));
    }
    Ok(())
}

/// `permguard host imports …` (BUG-0128).
pub(super) fn imports(
    globals: &Globals,
    about: &super::host::About,
    action: crate::args::HostImportsAction,
    trace: &Trace,
) -> Result<ExitCode, Failure> {
    let host = online_host_about(globals, trace, about.resource())?;
    match action {
        crate::args::HostImportsAction::Gaps {
            action:
                crate::args::HostImportGapsAction::Accept {
                    resource,
                    origin,
                    run,
                    reason,
                },
        } => {
            let accepted = host
                .accept_import_gaps(
                    &permguard_host_core::operations::membership::AcceptImportGaps {
                        idempotency: idempotency(),
                        resource,
                        origin,
                        run,
                        reason,
                    },
                )
                .map_err(failed)?;
            render_json(&accepted, globals, trace)?;
        }
    }
    Ok(ExitCode::SUCCESS)
}

/// What `host backup prepare` prints: the answer without the token, which went to its file.
#[derive(Debug, Serialize)]
struct BackupPreparedOut {
    operation_id: String,
    manifest: String,
    expires_at: String,
    receipt: permguard_host_core::operations::host::Receipt,
    token_out: String,
}

/// The token in a `--backup-token-file`, as `prepare` wrote it.
fn token_of(globals: &Globals, path: &std::path::Path) -> Result<String, Failure> {
    let bytes = crate::confirm::read_named(
        &rooted_file(globals, path),
        "--backup-token-file",
        "snapshot token",
        4096,
    )?;
    let token = String::from_utf8(bytes)
        .map_err(|_| Failure::usage("--backup-token-file does not hold a snapshot token"))?;
    let token = token.trim();
    if token.is_empty() {
        return Err(Failure::usage(
            "--backup-token-file does not hold a snapshot token",
        ));
    }
    Ok(token.to_owned())
}

/// `permguard host backup …` (TC-3).
pub(super) fn backup(
    globals: &Globals,
    about: &super::host::About,
    action: crate::args::HostBackupAction,
    trace: &Trace,
) -> Result<ExitCode, Failure> {
    use crate::args::HostBackupAction;
    use permguard_host_core::operations::host::{AbortBackup, FinalizeBackup};

    let host = online_host_about(globals, trace, about.resource())?;
    match action {
        HostBackupAction::Prepare { token_out } => {
            // The token's file first: a prepared backup always has its token somewhere, and a
            // file already there prepares nothing.
            let reserved = reserve(globals, &token_out)?;
            let prepared = host.prepare_backup().map_err(failed)?;
            if let Err(written) = reserved.fill(prepared.token.as_bytes()) {
                // The token exists nowhere else: abort the backup now rather than leave the Host
                // without mutations until the barrier expires (after the TC-3 review).
                let aborted = host.abort_backup(&AbortBackup {
                    token: prepared.token.clone(),
                });
                return Err(Failure::unavailable(match aborted {
                    Ok(_) => format!("{}; the backup was aborted", written.message),
                    Err(_) => format!(
                        "{}; the backup could not be aborted and holds mutations until {}",
                        written.message, prepared.expires_at
                    ),
                }));
            }
            render_json(
                &BackupPreparedOut {
                    operation_id: prepared.operation_id,
                    manifest: prepared.manifest,
                    expires_at: prepared.expires_at,
                    receipt: prepared.receipt,
                    token_out: rooted_file(globals, &token_out).display().to_string(),
                },
                globals,
                trace,
            )?;
        }
        HostBackupAction::Finalize {
            backup_token_file,
            snapshot_id,
        } => {
            let token = token_of(globals, &backup_token_file)?;
            let ended = host
                .finalize_backup(&FinalizeBackup { token, snapshot_id })
                .map_err(failed)?;
            render_json(&ended, globals, trace)?;
        }
        HostBackupAction::Abort { backup_token_file } => {
            let token = token_of(globals, &backup_token_file)?;
            let ended = host.abort_backup(&AbortBackup { token }).map_err(failed)?;
            render_json(&ended, globals, trace)?;
        }
        HostBackupAction::List => render_json(&host.backups().map_err(failed)?, globals, trace)?,
    }
    Ok(ExitCode::SUCCESS)
}

/// The Control Plane, as the Operations API's resources name it.
const CONTROL_PLANE: &str = "control";

/// Runs `permguard gc …` (TC-4).
pub fn gc_command(
    globals: &Globals,
    space: Option<&str>,
    action: crate::args::GcAction,
    trace: &Trace,
) -> Result<ExitCode, Failure> {
    use crate::args::{GcAction, GcObjectsAction, GcTenantAction};
    use permguard_host_core::operations::host::{GcPlanned, PlanGc, RunGc};

    let about = super::host::About::parse(None, space)?;
    let host = online_host_about(globals, trace, about.resource())?;
    let action = match action {
        GcAction::Objects { action } => action,
        GcAction::Tenant { action } => {
            let job = permguard_host::gc::TENANT;
            // The Plane whose tenant is deleted: the space's, a Control Plane's when none is named.
            let plane = match about.space.as_ref().map(|space| space.kind()) {
                None | Some(permguard_core::identifier::Kind::ControlPlane) => CONTROL_PLANE,
                Some(permguard_core::identifier::Kind::AuthorityPlane) => "authority",
                Some(other) => {
                    return Err(Failure::usage(format!(
                        "--space names a Control Plane or the Authority Plane, not a `{other}`"
                    )));
                }
            };
            match action {
                GcTenantAction::Plan { tenant, out } => {
                    let tenant =
                        permguard_core::identifier::Tenant::parse(&tenant).ok_or_else(|| {
                            Failure::usage(format!(
                                "--tenant takes a tenant, an Account ID of 16 decimal digits, \
                                 and `{tenant}` is not one"
                            ))
                        })?;
                    let reserved = reserve(globals, &out)?;
                    let planned = host
                        .plan_gc(
                            job,
                            &PlanGc {
                                idempotency: idempotency(),
                                resource: Some(
                                    permguard_core::authz::Resource::plane_tenant(plane, tenant)
                                        .to_string(),
                                ),
                            },
                        )
                        .map_err(failed)?;
                    fill(reserved, &planned)?;
                    render_json(&planned, globals, trace)?;
                }
                GcTenantAction::Run { confirm_file } => {
                    let plan: GcPlanned =
                        read_json(&rooted_file(globals, &confirm_file), "gc plan")?;
                    if plan.job != job {
                        return Err(Failure::usage(format!(
                            "--confirm-file plans the `{}` job, not `{job}`",
                            plan.job
                        )));
                    }
                    let ran = host
                        .run_gc(
                            job,
                            &RunGc {
                                idempotency: idempotency(),
                                receipt: plan.receipt,
                            },
                        )
                        .map_err(failed)?;
                    render_json(&ran, globals, trace)?;
                }
            }
            return Ok(ExitCode::SUCCESS);
        }
    };
    match action {
        GcObjectsAction::Plan {
            tenant,
            zone,
            ledger,
            out,
        } => {
            // An id is one component of the scope: anything else would move it (after the
            // review). A name is refused as one, never planned as a zone holding no ledger
            // (BUG-0297).
            if let Some(name) = zone
                .iter()
                .chain(ledger.iter())
                .find(|text| !catalog_id(text))
            {
                return Err(Failure::usage(format!(
                    "--zone and --ledger take ids, and `{name}` is not one: \
                     `permguard zones list` and `permguard ledgers list --zone <zone>` print them"
                )));
            }
            let tenant = crate::target::tenant(tenant.as_deref())?;
            let resource = match (zone, ledger) {
                (Some(zone_id), Some(ledger_id)) => Some(
                    permguard_core::authz::Resource::Ledger {
                        plane: CONTROL_PLANE.to_owned(),
                        tenant,
                        zone_id,
                        ledger_id,
                    }
                    .to_string(),
                ),
                (Some(zone_id), None) => Some(
                    permguard_core::authz::Resource::Zone {
                        plane: CONTROL_PLANE.to_owned(),
                        tenant,
                        zone_id,
                    }
                    .to_string(),
                ),
                _ => None,
            };
            let reserved = reserve(globals, &out)?;
            let planned = host
                .plan_gc(
                    permguard_host::gc::OBJECTS,
                    &PlanGc {
                        idempotency: idempotency(),
                        resource,
                    },
                )
                .map_err(failed)?;
            fill(reserved, &planned)?;
            render_json(&planned, globals, trace)?;
        }
        GcObjectsAction::Run { confirm_file } => {
            let plan: GcPlanned = read_json(&rooted_file(globals, &confirm_file), "gc plan")?;
            if plan.job != permguard_host::gc::OBJECTS {
                return Err(Failure::usage(format!(
                    "--confirm-file plans the `{}` job, not `objects`",
                    plan.job
                )));
            }
            let ran = host
                .run_gc(
                    permguard_host::gc::OBJECTS,
                    &RunGc {
                        idempotency: idempotency(),
                        receipt: plan.receipt,
                    },
                )
                .map_err(failed)?;
            render_json(&ran, globals, trace)?;
        }
    }
    Ok(ExitCode::SUCCESS)
}

/// Whether `text` is a catalog id: a UUID, as `zones list` and `ledgers list` print them. A name
/// is not one: the Host keys its streams by id, so a name would read as a ledger it does not hold
/// (BUG-0297). In either case: the Host answers for the text it is given.
pub(crate) fn catalog_id(text: &str) -> bool {
    Uuid::parse(&text.to_ascii_lowercase()).is_some()
}

/// One evidence stream of a ledger, as the Host answers it.
#[derive(Debug, Serialize)]
struct EvidenceStream {
    stream_type: String,
    /// Whether the Host serves this stream type at all.
    served: bool,
    /// Whether the Host's stream list names this ledger among the stream's resources: an empty
    /// `anchors` with `held: false` is a ledger the Host does not hold, not one without anchors.
    held: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    anchors: Option<permguard_host_core::operations::streams::AnchorList>,
}

/// What `evidence anchors` prints.
#[derive(Debug, Serialize)]
struct EvidenceAnchors {
    zone: String,
    ledger: String,
    resource: String,
    streams: Vec<EvidenceStream>,
}

/// The Data Plane, whose decision and event streams carry a ledger's evidence.
const DATA_PLANE: &str = "data";

/// Runs `permguard evidence …` (TC-5).
pub fn evidence_command(
    globals: &Globals,
    space: Option<&str>,
    action: crate::args::EvidenceAction,
    trace: &Trace,
) -> Result<ExitCode, Failure> {
    use crate::args::EvidenceAction;
    use permguard_client::host::StreamName;

    // The rotation is offline, on the backend's own store: the shell dispatches it apart.
    let EvidenceAction::Anchors {
        zone,
        ledger,
        tenant,
    } = action
    else {
        return Err(Failure::usage(
            "`evidence rotate-cursor-root` reads the backend offline, through no Operations API \
             (`admin`)",
        ));
    };
    // The Host keys its streams by id: a name would read as a ledger it does not hold (BUG-0297).
    if let Some(name) = [&zone, &ledger].into_iter().find(|text| !catalog_id(text)) {
        return Err(Failure::usage(format!(
            "the zone and the ledger are ids, and `{name}` is not one: \
             `permguard zones list` and `permguard ledgers list --zone <zone>` print them"
        )));
    }
    let resource = permguard_core::authz::Resource::Ledger {
        plane: DATA_PLANE.to_owned(),
        tenant: crate::target::tenant(tenant.as_deref())?,
        zone_id: zone.clone(),
        ledger_id: ledger.clone(),
    }
    .to_string();
    let about = super::host::About::parse(None, space)?;
    let host = online_host_about(globals, trace, about.resource())?;
    // Which streams list the ledger among their resources.
    let listed = host.streams().map_err(failed)?;
    let held = |stream_type: &str| {
        listed.streams.iter().any(|stream| {
            stream.plane == DATA_PLANE
                && stream.stream_type == stream_type
                && stream
                    .resources
                    .iter()
                    .any(|held| held.resource == resource)
        })
    };
    let mut streams = Vec::new();
    for stream_type in ["decisions", "events"] {
        let answer = host.stream_anchors(&StreamName {
            plane: DATA_PLANE,
            stream_type,
            resource: &resource,
        });
        streams.push(match answer {
            Ok(anchors) => EvidenceStream {
                stream_type: stream_type.to_owned(),
                served: true,
                held: held(stream_type),
                anchors: Some(anchors),
            },
            Err(failure) if failure.reason == permguard_core::codes::stream::LEDGER_NOT_HELD => {
                EvidenceStream {
                    stream_type: stream_type.to_owned(),
                    served: true,
                    held: false,
                    anchors: None,
                }
            }
            Err(failure) if failure.reason == permguard_core::codes::stream::STREAM_UNKNOWN => {
                EvidenceStream {
                    stream_type: stream_type.to_owned(),
                    served: false,
                    held: false,
                    anchors: None,
                }
            }
            Err(failure) => return Err(failed(failure)),
        });
    }
    // Ids that name nothing, or swapped: no stream of this Host holds the ledger, answered as not
    // found rather than as a served ledger with no anchors (BUG-0297).
    if !streams.iter().any(|stream| stream.held) {
        return Err(Failure::usage(format!(
            "this Host holds no decision or event stream of ledger {ledger} in zone {zone}: \
             check the ids (`permguard ledgers list --zone {zone}`), and that this Host is the \
             one whose Data Plane decides for the ledger"
        ))
        .named("not_found", permguard_core::codes::stream::LEDGER_NOT_HELD));
    }
    render_json(
        &EvidenceAnchors {
            zone,
            ledger,
            resource,
            streams,
        },
        globals,
        trace,
    )?;
    Ok(ExitCode::SUCCESS)
}

/// Writes each checkpoint of `held` to a new directory `out`, as its envelope, under its name:
/// what `audit verify --checkpoint` reads as is (BUG-0155).
fn write_checkpoints(
    globals: &Globals,
    out: &std::path::Path,
    held: &permguard_host_core::operations::host::AuditCheckpoints,
) -> Result<(), Failure> {
    let out = globals.workdir.join(out);
    std::fs::create_dir(&out).map_err(|error| {
        Failure::usage(format!(
            "{} must be a new directory: {error}",
            out.display()
        ))
    })?;
    for checkpoint in &held.checkpoints {
        let envelope = base64::Engine::decode(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD,
            &checkpoint.envelope,
        )
        .map_err(|_| Failure::usage(format!("{} is not base64url", checkpoint.name)))?;
        let name = std::path::Path::new(&checkpoint.name)
            .file_name()
            .ok_or_else(|| Failure::usage(format!("`{}` is not a file name", checkpoint.name)))?;
        // Owner-only and new, as every file the command line writes (`Reserved`).
        Reserved::claim(&out.join(name))?.fill(&envelope)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::unreachable)]

    use std::cell::RefCell;

    use permguard_client::Failure as ClientFailure;
    use permguard_host_core::operations::host::{
        AuditCheckpoints, AuditExportPage, AuditRecordPage, Effective, KeyBundlePage, KeyRevoked,
        PlanApproved, PlanList, Planned, RingRotated, RingView, Rings,
    };

    use super::*;

    /// A Host answering bundle and export pages from a script, and remembering what it was
    /// asked.
    #[derive(Default)]
    struct Pages {
        bundle: Vec<KeyBundlePage>,
        export: Vec<AuditExportPage>,
        asked_bundle: RefCell<Vec<KeyBundleQuery>>,
        asked_export: RefCell<Vec<AuditExportQuery>>,
        endless: bool,
    }

    fn bundle_page(
        manifest: &str,
        items: &[&str],
        next: Option<&str>,
        total: u64,
    ) -> KeyBundlePage {
        KeyBundlePage {
            resource: "host".to_owned(),
            manifest: manifest.to_owned(),
            bundle_digest: format!("digest-of-{manifest}"),
            total,
            items: items.iter().map(|item| (*item).to_owned()).collect(),
            next_cursor: next.map(str::to_owned),
        }
    }

    fn export_page(frontier: u64, next: Option<&str>) -> AuditExportPage {
        AuditExportPage {
            class: "security".to_owned(),
            resource: "host".to_owned(),
            records: Vec::new(),
            gaps: Vec::new(),
            frontier,
            next_cursor: next.map(str::to_owned),
            anchor: None,
            checkpoints: Vec::new(),
            omitted: 0,
            keys: None,
            verification_keys: None,
        }
    }

    impl Operations for Pages {
        fn key_bundle(&self, query: &KeyBundleQuery) -> Result<KeyBundlePage, ClientFailure> {
            let mut asked = self.asked_bundle.borrow_mut();
            asked.push(query.clone());
            if self.endless {
                return Ok(bundle_page("m", &["x"], Some("again"), 1));
            }
            Ok(self.bundle[asked.len() - 1].clone())
        }

        fn audit_export(
            &self,
            _class: &str,
            query: &AuditExportQuery,
        ) -> Result<AuditExportPage, ClientFailure> {
            let mut asked = self.asked_export.borrow_mut();
            asked.push(query.clone());
            Ok(self.export[asked.len() - 1].clone())
        }

        fn rings(&self) -> Result<Rings, ClientFailure> {
            unreachable!()
        }
        fn ring(&self, _: &str) -> Result<RingView, ClientFailure> {
            unreachable!()
        }
        fn ring_key_states(
            &self,
            _: &str,
        ) -> Result<permguard_host_core::operations::host::RingKeyStates, ClientFailure> {
            unreachable!()
        }
        fn rotate_ring(&self, _: &str, _: &RotateRing) -> Result<RingRotated, ClientFailure> {
            unreachable!()
        }
        fn plan_key_revoke(&self, _: &str, _: &PlanKeyRevoke) -> Result<Planned, ClientFailure> {
            unreachable!()
        }
        fn run_key_revoke(&self, _: &str, _: &RunKeyRevoke) -> Result<KeyRevoked, ClientFailure> {
            unreachable!()
        }
        fn audit_records(&self, _: &str, _: &AuditQuery) -> Result<AuditRecordPage, ClientFailure> {
            unreachable!()
        }
        fn audit_checkpoints(
            &self,
            _: &str,
            _: &AuditCheckpointQuery,
        ) -> Result<AuditCheckpoints, ClientFailure> {
            unreachable!()
        }
        fn audit_checkpoint(
            &self,
            _: &str,
            _: &permguard_host_core::operations::host::AuditCheckpointRequest,
        ) -> Result<permguard_host_core::operations::host::AuditCheckpointTaken, ClientFailure>
        {
            unreachable!()
        }
        fn effective_config(&self) -> Result<Effective, ClientFailure> {
            unreachable!()
        }
        fn plans(&self, _: Option<&str>) -> Result<PlanList, ClientFailure> {
            unreachable!()
        }
        fn approve_plan(&self, _: &str, _: &ApprovePlan) -> Result<PlanApproved, ClientFailure> {
            unreachable!()
        }
        fn prepare_backup(
            &self,
        ) -> Result<permguard_host_core::operations::host::BackupPrepared, ClientFailure> {
            unreachable!()
        }
        fn finalize_backup(
            &self,
            _: &permguard_host_core::operations::host::FinalizeBackup,
        ) -> Result<permguard_host_core::operations::host::BackupEnded, ClientFailure> {
            unreachable!()
        }
        fn abort_backup(
            &self,
            _: &permguard_host_core::operations::host::AbortBackup,
        ) -> Result<permguard_host_core::operations::host::BackupEnded, ClientFailure> {
            unreachable!()
        }
        fn backups(
            &self,
        ) -> Result<permguard_host_core::operations::host::BackupList, ClientFailure> {
            unreachable!()
        }
        fn plan_gc(
            &self,
            _: &str,
            _: &permguard_host_core::operations::host::PlanGc,
        ) -> Result<permguard_host_core::operations::host::GcPlanned, ClientFailure> {
            unreachable!()
        }
        fn run_gc(
            &self,
            _: &str,
            _: &permguard_host_core::operations::host::RunGc,
        ) -> Result<permguard_host_core::operations::host::GcRan, ClientFailure> {
            unreachable!()
        }
    }

    /// TC-2, after the review: a bundle's later pages present the first page's manifest and the
    /// cursor before them, and their items are all kept, in order.
    #[test]
    fn a_bundle_walks_every_page_at_its_first_frontier() {
        let host = Pages {
            bundle: vec![
                bundle_page("m", &["a", "b"], Some("c1"), 5),
                bundle_page("m", &["c", "d"], Some("c2"), 5),
                bundle_page("m", &["e"], None, 5),
            ],
            ..Pages::default()
        };
        let Ok(file) = bundle(&host, "host") else {
            panic!("walked");
        };
        assert_eq!(file.items, ["a", "b", "c", "d", "e"]);
        assert_eq!(
            (file.manifest.as_str(), file.resource.as_str()),
            ("m", "host")
        );
        let asked = host.asked_bundle.borrow();
        assert_eq!(asked.len(), 3);
        assert_eq!(
            (asked[0].frontier.as_deref(), asked[0].cursor.as_deref()),
            (None, None)
        );
        assert_eq!(
            (asked[1].frontier.as_deref(), asked[1].cursor.as_deref()),
            (Some("m"), Some("c1"))
        );
        assert_eq!(
            (asked[2].frontier.as_deref(), asked[2].cursor.as_deref()),
            (Some("m"), Some("c2"))
        );
    }

    /// A page of another frontier, a count the pages do not reach, a cursor that never ends:
    /// each refused, nothing written.
    #[test]
    fn a_bundle_that_does_not_hold_together_is_refused() {
        let moved = Pages {
            bundle: vec![
                bundle_page("m", &["a"], Some("c1"), 2),
                bundle_page("other", &["b"], None, 2),
            ],
            ..Pages::default()
        };
        assert!(bundle(&moved, "host").is_err());
        let short = Pages {
            bundle: vec![bundle_page("m", &["a"], None, 2)],
            ..Pages::default()
        };
        assert!(bundle(&short, "host").is_err());
        let endless = Pages {
            endless: true,
            ..Pages::default()
        };
        assert!(bundle(&endless, "host").is_err());
        assert_eq!(endless.asked_bundle.borrow().len(), MAX_PAGES);
    }

    /// An export's later pages present its first page's frontier and keep every page; a page of
    /// another frontier is refused.
    #[test]
    fn an_export_walks_every_page_at_its_first_frontier() {
        let host = Pages {
            export: vec![
                export_page(7, Some("c1")),
                export_page(7, Some("c2")),
                export_page(7, None),
            ],
            ..Pages::default()
        };
        let Ok(file) = audit_export(&host, "security", "host", None) else {
            panic!("walked");
        };
        assert_eq!((file.pages.len(), file.frontier), (3, 7));
        let asked = host.asked_export.borrow();
        assert_eq!(
            (asked[0].frontier, asked[0].cursor.as_deref()),
            (None, None)
        );
        assert_eq!(
            (asked[1].frontier, asked[1].cursor.as_deref()),
            (Some(7), Some("c1"))
        );
        assert_eq!(
            (asked[2].frontier, asked[2].cursor.as_deref()),
            (Some(7), Some("c2"))
        );
        let moved = Pages {
            export: vec![export_page(7, Some("c1")), export_page(8, None)],
            ..Pages::default()
        };
        assert!(audit_export(&moved, "security", "host", None).is_err());
    }

    /// TC-5, after the review, and BUG-0297: a zone or ledger is given by its id, a UUID; a name,
    /// or anything that would move the resource, is refused before the Host is asked.
    #[test]
    fn an_id_is_a_catalog_uuid() {
        assert!(catalog_id("0198f3bb-0000-7000-8000-000000000002"));
        assert!(catalog_id("01A1549A-F6D7-7687-9253-E7CB4633FB32"));
        for bad in [
            "",
            "z1",
            "acme",
            "main-ledger",
            "z/1",
            "x/zone/y",
            "0198f3bb-0000-7000-8000-00000000000/",
            "0198f3bb_0000-7000-8000-000000000002",
            "0198f3bb-0000-7000-8000-0000000000021",
            "*",
            &"a".repeat(129),
        ] {
            assert!(!catalog_id(bad), "{bad}");
        }
    }

    /// TC-2, after the review: an `--out` file is claimed before the Host is asked, refused when
    /// it exists, removed when nothing fills it, and owner-only when filled.
    #[test]
    fn an_out_file_is_claimed_new_and_removed_unfilled() {
        let directory = std::env::temp_dir().join(format!(
            "permguard-cli-reserved-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).expect("a directory");
        let path = directory.join("plan.json");
        let claimed = Reserved::claim(&path).unwrap_or_else(|_| panic!("claimed"));
        assert!(path.exists(), "claimed before the Host is asked");
        assert!(
            Reserved::claim(&path).is_err(),
            "an existing file is refused"
        );
        drop(claimed);
        assert!(!path.exists(), "an unfilled claim leaves nothing");
        let claimed = Reserved::claim(&path).unwrap_or_else(|_| panic!("claimed again"));
        if claimed.fill(b"{}").is_err() {
            panic!("filled");
        }
        assert_eq!(std::fs::read(&path).expect("read"), b"{}");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&path)
                .expect("metadata")
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        let _ = std::fs::remove_dir_all(&directory);
    }

    /// The file `bundle export` writes is the file `ledgers import --bundle` reads, and a file of
    /// the manifest and the items alone still reads.
    #[test]
    fn a_bundle_file_reads_back_as_written() {
        let written = serde_json::to_vec(&BundleFile {
            resource: "host".to_owned(),
            manifest: "m".to_owned(),
            bundle_digest: "d".to_owned(),
            items: vec!["a".to_owned()],
        })
        .expect("serialized");
        let read: BundleFile = serde_json::from_slice(&written).expect("read back");
        assert_eq!((read.manifest.as_str(), read.items.len()), ("m", 1));
        let minimal: BundleFile =
            serde_json::from_slice(br#"{"manifest":"m","items":[]}"#).expect("still reads");
        assert!(minimal.resource.is_empty());
        assert!(
            serde_json::from_slice::<BundleFile>(br#"{"manifest":"m","items":[],"x":1}"#).is_err()
        );
    }
}
