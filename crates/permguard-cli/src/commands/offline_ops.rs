// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! `permguard backup verify` and `permguard migrate …` (TC-3): a snapshot checked against its
//! signed manifest, and the layout migrations of a stopped server's volume, offline.
//!
//! | Command            | Does                                                                     |
//! | ------------------ | ------------------------------------------------------------------------ |
//! | `backup verify`    | the snapshot's files against the manifest, under the exported bundle     |
//! | `migrate plan`     | holds the volume, signs a plan naming the subsystem and the backup       |
//! | `migrate run`      | checks the plan against the volume and its claim, spends it, migrates    |
//! | `migrate status`   | every subsystem laid out, its version, generation and phase              |
//! | `migrate rollback` | a committed migration back to its old generation                         |
//! | `migrate import`   | the volume into the `postgresql-s3` backend, store by store              |
//!
//! The migrations are the server binary's own (`permguard_offline::migrate`): one implementation,
//! reached from both. `decisions` and `events` are refused at plan and at run: the stores they
//! archived, the Data Plane's version 1 decision spool and legacy event journals, are gone, and a
//! volume starts empty (`req1-iam-community.md` A structural change, S-001).

use permguard_core::encoding::hex;
use std::path::Path;
use std::process::ExitCode;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::Serialize;

use permguard_host::operations::backup::{self, Consistency};
use permguard_host::operations::journal::Initiator;
use permguard_host::operations::mutation::Mutations;
use permguard_offline::MigrateCommand;

use super::host::{
    INITIATOR, Reserved, claim, custodian, hold, open_identity, open_plans, refusal_text,
    rooted_file, volume_of,
};
use super::host_ops::BundleFile;
use crate::args::{BackupVerifyAction, Globals, MigrateAction};
use crate::failure::Failure;
use crate::output::Report;
use crate::session::render;
use crate::trace::Trace;

/// The most bytes a manifest or a bundle file is read to.
const MAX_FILE_BYTES: usize = 64 * 1024 * 1024;

/// What `backup verify` answers of a snapshot.
#[derive(Debug, Serialize)]
struct BackupVerified {
    /// `application_consistent` or `crash_consistent`.
    consistency: String,
    operation_id: String,
    /// The volume snapshotted.
    #[serde(skip_serializing_if = "Option::is_none")]
    volume_id: Option<String>,
    /// The deployment snapshotted, on `postgresql-s3`: the id its database keeps.
    #[serde(skip_serializing_if = "Option::is_none")]
    deployment: Option<String>,
    host_id: String,
    /// When the manifest was signed, RFC 3339.
    at: String,
    /// The files, rows and objects that differ from the manifest; empty when it is consistent.
    differences: Vec<String>,
    /// Append-only files grown past the prepare, their bound prefix intact.
    grown: Vec<String>,
    /// Files a writer the barrier does not pause started past the prepare: a journal, a CBOR
    /// sequence, an audit trail's files.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    started: Vec<String>,
    /// Views replaced with a later value, the clock's high-water mark (BUG-0206).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    refreshed: Vec<String>,
}

impl Report for BackupVerified {
    fn render_terminal(&self, out: &mut dyn std::io::Write) -> std::io::Result<()> {
        writeln!(out, "Snapshot {}", self.consistency.replace('_', "-"))?;
        writeln!(out, "backup       {}", self.operation_id)?;
        if let Some(volume_id) = &self.volume_id {
            writeln!(out, "volume_id    {volume_id}")?;
        }
        if let Some(deployment) = &self.deployment {
            writeln!(out, "deployment   {deployment}")?;
        }
        writeln!(out, "host_id      {}", self.host_id)?;
        writeln!(out, "prepared at  {}", self.at)?;
        for difference in &self.differences {
            writeln!(out, "differs      {difference}")?;
        }
        for grown in &self.grown {
            writeln!(out, "grown        {grown}")?;
        }
        for started in &self.started {
            writeln!(out, "started      {started}")?;
        }
        for refreshed in &self.refreshed {
            writeln!(out, "refreshed    {refreshed}")?;
        }
        Ok(())
    }
}

/// The manifest file: its COSE bytes, or their base64url text as the Host prints them.
fn manifest_bytes(bytes: Vec<u8>) -> Vec<u8> {
    std::str::from_utf8(&bytes)
        .ok()
        .map(str::trim)
        .and_then(|text| URL_SAFE_NO_PAD.decode(text).ok())
        .unwrap_or(bytes)
}

fn read(path: &Path, flag: &str, what: &str) -> Result<Vec<u8>, Failure> {
    crate::confirm::read_named(path, flag, what, MAX_FILE_BYTES)
}

/// Runs `permguard backup …`.
pub fn backup_command(
    globals: &Globals,
    server_config: Option<&Path>,
    action: BackupVerifyAction,
    trace: &Trace,
) -> Result<ExitCode, Failure> {
    let BackupVerifyAction::Verify {
        manifest,
        bundle,
        pin,
    } = action;
    let shared = super::shared::keeps_no_volume(server_config)?;
    let manifest = manifest_bytes(read(
        &rooted_file(globals, &manifest),
        "--manifest",
        "snapshot manifest",
    )?);
    let held: BundleFile = serde_json::from_slice(&read(
        &rooted_file(globals, &bundle),
        "--bundle",
        "keys bundle",
    )?)
    .map_err(|error| Failure::usage(format!("--bundle: not a keys bundle file: {error}")))?;
    let decode = |value: &str| {
        URL_SAFE_NO_PAD
            .decode(value)
            .map_err(|_| Failure::usage("--bundle: a member is not base64url"))
    };
    let bundle_manifest = decode(&held.manifest)?;
    let items = held
        .items
        .iter()
        .map(|item| decode(item))
        .collect::<Result<Vec<_>, _>>()?;
    let verified = if shared {
        super::shared::backup_verified(server_config, &manifest, &bundle_manifest, &items, &pin)?
    } else {
        backup::verify(
            &volume_of(globals)?,
            &manifest,
            &bundle_manifest,
            &items,
            &pin,
        )
    };
    let verdict = verified.map_err(|error| {
        Failure::not_passed(error, permguard_core::codes::client::BACKUP_UNVERIFIED)
    })?;
    let (consistency, differences) = match verdict.consistency {
        Consistency::ApplicationConsistent => ("application_consistent", Vec::new()),
        Consistency::CrashConsistent(differences) => ("crash_consistent", differences),
    };
    let report = BackupVerified {
        consistency: consistency.to_owned(),
        operation_id: hex(&verdict.manifest.operation_id),
        volume_id: (!shared).then(|| hex(&verdict.manifest.volume_id)),
        deployment: shared.then(|| hex(&verdict.manifest.volume_id)),
        host_id: hex(&verdict.manifest.host_id),
        at: permguard_core::time::to_rfc3339(
            i64::try_from(verdict.manifest.at).unwrap_or(i64::MAX),
        ),
        differences,
        grown: verdict.grown,
        started: verdict.started,
        refreshed: verdict.refreshed,
    };
    render(&report, globals.output, trace)?;
    if report.differences.is_empty() {
        Ok(ExitCode::SUCCESS)
    } else {
        Err(Failure::not_passed(
            "the snapshot differs from its manifest: it is only crash-consistent and must pass \
             normal recovery",
            permguard_core::codes::client::BACKUP_UNVERIFIED,
        ))
    }
}

/// What a migrate command printed, line by line, as the server binary prints it.
#[derive(Debug, Serialize)]
struct Migrated {
    #[serde(skip_serializing_if = "Option::is_none")]
    subsystem: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    plan_id: Option<String>,
    lines: Vec<String>,
}

impl Report for Migrated {
    fn render_terminal(&self, out: &mut dyn std::io::Write) -> std::io::Result<()> {
        for line in &self.lines {
            writeln!(out, "{line}")?;
        }
        Ok(())
    }
}

/// What `migrate plan` answers.
#[derive(Debug, Serialize)]
struct MigratePlan {
    subsystem: String,
    backup: String,
    volume_id: String,
    generation: u64,
    plan_id: String,
    plan_digest: String,
    /// RFC 3339.
    expires: String,
}

impl Report for MigratePlan {
    fn render_terminal(&self, out: &mut dyn std::io::Write) -> std::io::Result<()> {
        writeln!(out, "Migration planned ({}, offline)", self.subsystem)?;
        writeln!(out, "backup      {}", self.backup)?;
        writeln!(out, "volume_id   {}", self.volume_id)?;
        writeln!(out, "generation  {}", self.generation)?;
        writeln!(out, "plan_id     {}", self.plan_id)?;
        writeln!(out, "digest      {}", self.plan_digest)?;
        writeln!(out, "expires     {}", self.expires)?;
        writeln!(out)?;
        writeln!(
            out,
            "Run it with `migrate run --confirm-file <file>`, the claim unchanged."
        )
    }
}

/// What a migration plan stores for its run: the subsystem, the volume, the backup, and the
/// legacy locations, one per line. None of them may hold a line break.
fn stored_target(subsystem: &str, volume_id: &str, backup: &str, legacy: &[String]) -> String {
    let mut lines = vec![
        subsystem.to_owned(),
        volume_id.to_owned(),
        backup.to_owned(),
    ];
    lines.extend(legacy.iter().cloned());
    lines.join("\n")
}

/// A printable value of 1 to 256 bytes, kept in a plan.
fn printable(value: &str, what: &str) -> Result<(), Failure> {
    if value.trim().is_empty() || value.len() > 256 || value.chars().any(char::is_control) {
        return Err(Failure::usage(format!(
            "{what} is printable text of 1 to 256 bytes"
        )));
    }
    Ok(())
}

/// Runs `permguard migrate …`.
pub fn migrate_command(
    globals: &Globals,
    server_config: Option<&Path>,
    action: MigrateAction,
    trace: &Trace,
) -> Result<ExitCode, Failure> {
    // A migration acts on a volume: a server that keeps none has nothing here to show (BUG-0347).
    super::shared::on_volume(server_config, "`migrate` on a volume")?;
    let volume = volume_of(globals)?;
    match action {
        MigrateAction::Status => {
            // A read: a forensic volume is shown too.
            let held = hold(&volume, trace)?;
            let lines = migrate_held(&held, &MigrateCommand::Status { volume })
                .map_err(Failure::unavailable)?;
            render(
                &Migrated {
                    subsystem: None,
                    plan_id: None,
                    lines,
                },
                globals.output,
                trace,
            )?;
        }
        MigrateAction::Rollback { subsystem } => {
            // A write: a volume restored for forensics is refused.
            let held = claim(&volume, trace)?;
            let lines = migrate_held(
                &held,
                &MigrateCommand::Rollback {
                    volume,
                    subsystem: subsystem.clone(),
                },
            )
            .map_err(Failure::unavailable)?;
            render(
                &Migrated {
                    subsystem: Some(subsystem),
                    plan_id: None,
                    lines,
                },
                globals.output,
                trace,
            )?;
        }
        MigrateAction::Plan {
            subsystem,
            backup,
            legacy,
            out,
        } => plan(
            globals,
            server_config,
            &volume,
            &subsystem,
            &backup,
            &legacy,
            &rooted_file(globals, &out),
            trace,
        )?,
        MigrateAction::Import => {
            let imported = super::shared::import(&volume, server_config, trace)?;
            render(&imported, globals.output, trace)?;
        }
        MigrateAction::Run { confirm_file } => {
            run(
                globals,
                server_config,
                &volume,
                confirm_file.as_deref(),
                trace,
            )?;
        }
    }
    Ok(ExitCode::SUCCESS)
}

/// The server binary's migration `what` on `held`, its lines kept.
fn migrate_held(
    held: &permguard_host::storage::volume::Volume,
    what: &MigrateCommand,
) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    permguard_offline::migrate_on(held, what, &mut out).map_err(|error| format!("{error:#}"))?;
    Ok(lines_of(&out))
}

fn lines_of(out: &[u8]) -> Vec<String> {
    String::from_utf8_lossy(out)
        .lines()
        .map(str::to_owned)
        .collect()
}

/// The rings whose legacy directory `--legacy <ring>=<directory>` may move: the Host's own, since
/// a Plane's space is new in this release and its sets have no legacy directory.
const LEGACY_RINGS: [&str; 1] = [permguard_host::keys::ring::HOST_OPERATIONS];

/// Refuses `--legacy` values the subsystem's migration would refuse, before a plan is signed or
/// spent (after the TC-3 review), and a location that is not a directory: named, the legacy data
/// is there, and a mistyped one would run as "nothing to migrate" and spend the plan (BUG-0189).
///
/// A location is checked where the migration reads it: a ring's directory relative to where this
/// runs, the audit chain's relative to the volume, as `audit.directory` is.
///
/// `decisions` and `events` are refused here, at plan and at run alike: they archived the Data
/// Plane's version 1 decision spool and its legacy event journals, which no build keeps or reads
/// any more (S-001), so they have nothing to migrate.
fn checked_legacy(subsystem: &str, volume: &Path, legacy: &[String]) -> Result<(), Failure> {
    if let Some(gone) = retired_subsystem(subsystem) {
        return Err(Failure::usage(gone));
    }
    for location in legacy {
        printable(location, "--legacy")?;
    }
    let existing = |location: &str, named: &Path, relative_to: &str| -> Result<(), Failure> {
        if named.is_dir() {
            return Ok(());
        }
        Err(Failure::usage(format!(
            "`--legacy {location}`: `{}` is not a directory; name where the legacy data moved, \
             relative to {relative_to}, or leave --legacy out for the default location",
            named.display()
        )))
    };
    match subsystem {
        "keys" => {
            let mut seen = Vec::new();
            for location in legacy {
                let (ring, directory) = location.split_once('=').ok_or_else(|| {
                    Failure::usage(format!("`--legacy {location}` is not `<ring>=<directory>`"))
                })?;
                if !LEGACY_RINGS.contains(&ring) || directory.is_empty() {
                    return Err(Failure::usage(format!(
                        "`--legacy {location}`: the rings with a legacy directory are {}",
                        LEGACY_RINGS.join(", ")
                    )));
                }
                if seen.contains(&ring) {
                    return Err(Failure::usage(format!(
                        "`{ring}` is named twice by --legacy"
                    )));
                }
                seen.push(ring);
                existing(location, Path::new(directory), "where this runs")?;
            }
            Ok(())
        }
        "audit" if legacy.len() > 1 => Err(Failure::usage(format!(
            "`{subsystem}` takes one --legacy directory"
        ))),
        "audit" => legacy.iter().try_for_each(|location| {
            let given = Path::new(location);
            let read = if given.is_relative() {
                volume.join(given)
            } else {
                given.to_path_buf()
            };
            existing(location, &read, "the volume")
        }),
        _ => Ok(()),
    }
}

/// Why `subsystem` has nothing to migrate, when its store is gone (S-001).
fn retired_subsystem(subsystem: &str) -> Option<String> {
    let store = match subsystem {
        "decisions" => "the Data Plane's version 1 decision spool (`data/decisions/spool`)",
        "events" => "the Data Plane's legacy event journals (`data/events`)",
        _ => return None,
    };
    Some(format!(
        "`{subsystem}` has nothing to migrate: {store} is gone, with its archive; the Data Plane \
         records every decision and event on its Host's stream, and a volume starts empty"
    ))
}

#[allow(clippy::too_many_arguments)]
fn plan(
    globals: &Globals,
    server_config: Option<&Path>,
    volume: &Path,
    subsystem: &str,
    backup: &str,
    legacy: &[String],
    out: &Path,
    trace: &Trace,
) -> Result<(), Failure> {
    use permguard_host::api::plans::{Issue, sign_plan};
    use permguard_host::operations::mutation::{Applied, Begin, Failure as Refused};
    use permguard_host::operations::plan::{MIGRATE, PlanSigner};

    printable(backup, "--backup")?;
    checked_legacy(subsystem, volume, legacy)?;
    let now = permguard_core::time::unix_now();
    let config = config_of(server_config)?;
    let bound = legacy.to_vec();
    for value in &bound {
        printable(value, "a bound location")?;
    }
    // Claimed before anything is signed: an `--out` already there plans nothing.
    let reserved = Reserved::claim(out)?;
    let held = claim(volume, trace)?;
    let custodian = custodian(&held, server_config)?;
    let opened = open_identity(&held, server_config)?;
    let mutations =
        Mutations::open_offline_as(&held, permguard_core::build::VERSION, Some(&opened)).map_err(
            |error| Failure::unavailable(format!("opening the mutation journal: {error}")),
        )?;
    mutations
        .recover(&permguard_host::identity::Identities(&opened))
        .map_err(|error| Failure::unavailable(format!("recovering: {error}")))?;
    let time = std::sync::Arc::new(permguard_host::time::TimeGuard::system(
        config.time_max_clock_skew(),
    ));
    let rings =
        permguard_offline::volume::rings(&config, &held, opened.host_id(), None, &custodian, time)
            .map_err(|error| Failure::unavailable(format!("the key rings: {error:#}")))?;
    let signer = rings
        .iter()
        .find(|ring| ring.id() == permguard_host::keys::ring::HOST_OPERATIONS);
    let planner = planner();
    let mut parameters: Vec<(&str, &str)> = vec![("subsystem", subsystem), ("backup", backup)];
    parameters.extend(bound.iter().map(|location| ("legacy", location.as_str())));
    let issued = sign_plan(
        signer.map(|ring| ring.as_ref() as &dyn PlanSigner),
        Issue {
            kind: MIGRATE,
            internal: MIGRATE,
            stored_target: stored_target(subsystem, &held.id_hex(), backup, &bound),
            target: held.id_hex(),
            revision: held.generation(),
            parameters: &parameters,
            principal: &planner,
        },
        opened.host_id(),
        false,
        now,
    )
    .map_err(|refusal| {
        Failure::unavailable(format!(
            "{}: configure `operations.keys` in the server's configuration, `--server-config \
             <file>`, and start the server once",
            refusal_text(&refusal)
        ))
    })?;
    // The receipt's file first, then the plan: a plan held is never without its file.
    reserved.fill(&issued.envelope)?;
    let replay = open_plans(&held, &mutations, now)?;
    let target = Some(format!("migrate-plan:{subsystem}:{}", issued.plan.plan_id));
    let recorded = mutations.run(
        Begin {
            domain: permguard_host::api::replay::DOMAIN,
            operation: "migrate.plan",
            action: "host.migrate.planned",
            initiator: Initiator::System(INITIATOR.to_owned()),
            request: None,
            target: target.clone(),
        },
        |applying| {
            replay
                .plan(applying, issued.plan.clone())
                .map_err(|refusal| Refused::Refused(refusal_text(&refusal)))?;
            Ok(Applied {
                revision: held.generation(),
                target: target.clone(),
                value: (),
            })
        },
    );
    if let Err(error) = recorded {
        let _ = std::fs::remove_file(out);
        return Err(Failure::unavailable(format!("recording the plan: {error}")));
    }
    trace.say(format!("plan receipt written to {}", out.display()));
    render(
        &MigratePlan {
            subsystem: subsystem.to_owned(),
            backup: backup.to_owned(),
            volume_id: held.id_hex(),
            generation: held.generation(),
            plan_id: issued.plan.plan_id.clone(),
            plan_digest: issued.plan_digest,
            expires: permguard_host::api::rfc3339(issued.expires),
        },
        globals.output,
        trace,
    )
}

fn run(
    globals: &Globals,
    server_config: Option<&Path>,
    volume: &Path,
    confirm_file: Option<&Path>,
    trace: &Trace,
) -> Result<(), Failure> {
    use permguard_host::operations::plan::MIGRATE;

    let not_a_receipt = || Failure::usage("--confirm-file is not a migration's receipt");
    let now = permguard_core::time::unix_now();
    let receipt = crate::confirm::read_bytes(
        confirm_file,
        "migration receipt",
        permguard_host::operations::plan::MAX_ENVELOPE_BYTES,
    )?;
    // Refused before the volume is held when the configuration allows no offline migration.
    config_of(server_config)?;
    // Held from the plan's check to the migration's end: no new claim slips between them.
    let held = claim(volume, trace)?;
    let (plan_id, migration) = {
        let opened = open_identity(&held, server_config)?;
        let mutations =
            Mutations::open_offline_as(&held, permguard_core::build::VERSION, Some(&opened))
                .map_err(|error| {
                    Failure::unavailable(format!("opening the mutation journal: {error}"))
                })?;
        mutations
            .recover(&permguard_host::identity::Identities(&opened))
            .map_err(|error| Failure::unavailable(format!("recovering: {error}")))?;
        let replay = open_plans(&held, &mutations, now)?;
        let planner = planner();
        let plan = permguard_host::api::plans::held_plan(
            &replay,
            &planner,
            &receipt,
            opened.host_id(),
            now,
            &permguard_host::api::plans::Standing::offline(),
        )
        .map_err(|refusal| Failure::usage(format!("--confirm-file: {}", refusal_text(&refusal))))?;
        if plan.kind != MIGRATE || plan.operation != MIGRATE {
            return Err(not_a_receipt());
        }
        let mut lines = plan.target.split('\n');
        let (Some(subsystem), Some(volume_id), Some(backup)) =
            (lines.next(), lines.next(), lines.next())
        else {
            return Err(not_a_receipt());
        };
        let bound: Vec<String> = lines.map(str::to_owned).collect();
        if volume_id != held.id_hex() {
            return Err(Failure::usage("the plan migrates another volume"));
        }
        if plan.revision != held.generation() {
            return Err(Failure::usage(format!(
                "the plan was made under the claim generation {}, the volume is held under {}: \
                 plan again",
                plan.revision,
                held.generation()
            )));
        }
        let migration = migration_of(volume, subsystem, backup, &bound)?;
        // Spent before the migration: whatever happens to it, the receipt runs once.
        permguard_host::api::plans::consume_plan(&mutations, &replay, &planner, &plan)
            .map_err(|error| Failure::unavailable(format!("consuming the plan: {error}")))?;
        (plan.plan_id, migration)
    };
    let (subsystem, what) = &migration;
    let migrated = migrate_held(&held, what);
    // After the plan is spent a failure says so: a run again is refused, the cause fixed and
    // planned again (after the TC-3 review).
    let lines = migrated.map_err(|error| {
        Failure::unavailable(format!(
            "the plan {plan_id} is spent and the migration did not complete: {error}; fix the \
             cause, then `migrate plan` again"
        ))
    })?;
    render(
        &Migrated {
            subsystem: Some(subsystem.clone()),
            plan_id: Some(plan_id),
            lines,
        },
        globals.output,
        trace,
    )
}

/// The migration a plan names: its subsystem, and the server binary's command.
type Migration = (String, MigrateCommand);

/// The migration a plan's stored values name, refused before the plan is spent when its values
/// are not that migration's.
fn migration_of(
    volume: &Path,
    subsystem: &str,
    backup: &str,
    bound: &[String],
) -> Result<Migration, Failure> {
    let refused =
        |error: Failure| Failure::usage(format!("the plan cannot run: {}", error.message));
    checked_legacy(subsystem, volume, bound).map_err(refused)?;
    let volume = volume.to_path_buf();
    let backup = backup.to_owned();
    let one = || bound.first().map(std::path::PathBuf::from);
    let what = match subsystem {
        "keys" => MigrateCommand::Keys {
            volume,
            backup,
            legacy: bound.to_vec(),
        },
        "audit" => MigrateCommand::Audit {
            volume,
            backup,
            legacy: one(),
        },
        other => {
            return Err(Failure::usage(format!(
                "the plan names `{other}`, which is not a migration"
            )));
        }
    };
    Ok((subsystem.to_owned(), what))
}

/// The server's configuration as an offline command reads it: `--server-config` and the
/// environment, or the environment alone over the defaults (BUG-0085); a refusal names where the
/// setting came from.
pub(super) fn server_config_of(
    server_config: Option<&Path>,
) -> Result<permguard_core::Config, Failure> {
    permguard_offline::volume::config(permguard_core::build::VERSION, server_config).map_err(
        |error| {
            Failure::usage(match server_config {
                Some(_) => format!("--server-config: {error:#}"),
                None => format!(
                    "the configuration read from the environment (no --server-config): {error:#}"
                ),
            })
        },
    )
}

/// The configuration a migration reads, refused when it requires dual control ([`offline_config`]):
/// a migration acts on a volume, so a deployment whose backend keeps none has nothing for it to act
/// on (iteration 03, decisions E5 and E19).
pub(super) fn config_of(server_config: Option<&Path>) -> Result<permguard_core::Config, Failure> {
    let config = offline_config(server_config)?;
    if !config.storage_backend().has_volume() {
        return Err(Failure::usage(permguard_core::volume::unsupported(
            config.storage_backend(),
            "an offline migration",
        ))
        .named(
            "conflict",
            permguard_core::codes::storage::BACKEND_UNSUPPORTED,
        ));
    }
    Ok(config)
}

/// The configuration a restore or a migration reads, refused when it requires dual control: an
/// offline plan then needs an approval, which an offline command cannot collect.
pub(super) fn offline_config(
    server_config: Option<&Path>,
) -> Result<permguard_core::Config, Failure> {
    let config = server_config_of(server_config)?;
    if config
        .assurance()
        .requires(permguard_core::assurance::Control::OperationsDualControl)
    {
        return Err(Failure::usage(
            "the assurance profile requires dual control, under which an offline restore or \
             migration needs an approval that no offline volume can collect yet: nothing was \
             planned",
        ));
    }
    Ok(config)
}

/// Who plans an offline operation: the initiator every offline command acts as.
pub(super) fn planner() -> permguard_core::authz::Principal {
    permguard_core::authz::Principal::Offline
}

#[cfg(test)]
mod tests {
    use super::*;

    /// TC-3: a manifest file reads as the COSE bytes or as their base64url text.
    #[test]
    fn a_manifest_reads_raw_or_as_text() {
        let raw = vec![0x84_u8, 0x40, 0xa0, 0x41, 0x00];
        assert_eq!(manifest_bytes(raw.clone()), raw);
        let text = format!("{}\n", URL_SAFE_NO_PAD.encode(&raw)).into_bytes();
        assert_eq!(manifest_bytes(text), raw);
    }

    /// TC-3, after the review: a plan's legacy values are checked again before it is spent, and a
    /// subsystem whose store is gone (S-001) never runs.
    #[test]
    fn a_plan_runs_only_what_it_bound() {
        let volume = Path::new("/volume");
        assert!(migration_of(volume, "keys", "snap", &["nothing=/d".to_owned()]).is_err());
        assert!(
            migration_of(volume, "audit", "snap", &[])
                .is_ok_and(|(subsystem, what)| subsystem == "audit"
                    && matches!(what, MigrateCommand::Audit { .. }))
        );
        assert!(migration_of(volume, "other", "snap", &[]).is_err());
    }

    /// `req1-iam-community.md` A structural change (S-001): `decisions` and `events` archived the
    /// Data Plane's legacy decision spool and event journals, which are gone; they are refused at
    /// plan and at run, saying why, and never reach the server binary's migration.
    #[test]
    fn a_subsystem_whose_store_is_gone_is_refused_saying_why() {
        let volume = Path::new("/volume");
        for (subsystem, store) in [
            ("decisions", "decision spool"),
            ("events", "event journals"),
        ] {
            let refused = checked_legacy(subsystem, volume, &[]).expect_err(subsystem);
            assert!(
                refused.message.contains("nothing to migrate")
                    && refused.message.contains(store)
                    && refused.message.contains("is gone"),
                "{}",
                refused.message
            );
            let refused = migration_of(volume, subsystem, "snap", &[]).expect_err(subsystem);
            assert!(
                refused.message.contains("the plan cannot run")
                    && refused.message.contains("nothing to migrate"),
                "{}",
                refused.message
            );
        }
    }

    /// TC-3: a plan keeps the subsystem, the volume, the backup and the legacy locations, and
    /// refuses a value that would break its lines.
    #[test]
    fn a_plan_binds_its_values_one_per_line() {
        assert_eq!(
            stored_target("keys", "ab", "snap-1", &["control=dir".to_owned()]),
            "keys\nab\nsnap-1\ncontrol=dir"
        );
        assert!(printable("snap\n2", "--backup").is_err());
        assert!(printable("", "--backup").is_err());
        assert!(printable("snap-2026-10-25", "--backup").is_ok());
    }
}
