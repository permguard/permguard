// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! `permguard restore plan|run` (WP-7.9; `req1-iam-community.md` Restore and clone): a snapshot
//! restored offline, the server stopped, every space of the Host with it.
//!
//! | Step   | Does                                                                                      |
//! | ------ | ----------------------------------------------------------------------------------------- |
//! | `plan` | holds the volume, proves the fence, scans it, opens its identity and rings, signs a plan   |
//! | `run`  | checks the plan against the volume and its claim, scans again, consumes it, transitions    |
//!
//! The scan is the storage library's over every journal and object tree, and the layout's over
//! `spaces/` and each space's `tenants/` directories. The fence is proven before anything opens
//! the identity, whose open records a new `BOOT`: the plan binds the snapshot's boot id and the
//! claim generation it proved, and the run requires that same generation.
//!
//! | Mode       | The run, in order                                                                     |
//! | ---------- | ------------------------------------------------------------------------------------- |
//! | `dr`       | every space's producer runs rolled over (WP-7.7), the `authority.tokens` keys revoked, the Authority Plane's status lists retired, the marker naming the Authority and Control Planes' spaces awaiting reconcile, the plan spent |
//! | `forensic` | the marker, the plan spent                                                            |
//! | `clone`    | the plan spent, the offline emergency reset, the snapshot's spaces retired, the marker |
//!
//! Every step is done again by a run a crash interrupted before the marker, which refuses a second
//! run. Before either step writes anything, the recovery key the configuration resolves must be the
//! one the snapshot's manifest binds (TS-5). A forensic volume is terminal: no later restore but a
//! forensic one, and no offline command that writes, works on it.

use permguard_core::encoding::hex;
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;

use serde::Serialize;

use permguard_host::operations::journal::Initiator;
use permguard_host::operations::mutation::Mutations;
use permguard_host::restore::{self, Marker, Mode, VolumeRestore};
use permguard_host::spaces::SpaceStore as _;
use permguard_host::storage::volume::Volume;

use super::host::{
    INITIATOR, ResetReport, audit_offline, custodian, emergency, hold, open_identity, open_plans,
    refusal_text, reset_report, volume_of, write_new,
};
use super::offline_ops::{config_of, planner};
use crate::args::{Globals, RestoreAction};
use crate::failure::{EXIT_READY, Failure};
use crate::output::Report;
use crate::session::render;
use crate::trace::Trace;

/// At most this many findings are named in a refusal; the count says the rest.
const NAMED_FINDINGS: usize = 10;

/// What a plan step answers.
#[derive(Debug, Serialize)]
struct RestorePlan {
    mode: String,
    host_id: String,
    volume_id: String,
    /// The claim generation the fence was proven under, which the run requires.
    generation: u64,
    /// The boot id of the snapshot's last start.
    previous_boot_id: String,
    files_checked: u64,
    /// The spaces the registry holds, `<plane_id> <identifier>`: what a `dr` keeps, a `clone`
    /// retires and a `forensic` restore never serves.
    spaces: Vec<String>,
    reason: String,
    plan_id: String,
    plan_digest: String,
    /// RFC 3339.
    expires: String,
}

impl Report for RestorePlan {
    fn render_terminal(&self, out: &mut dyn std::io::Write) -> std::io::Result<()> {
        writeln!(out, "Restore planned ({}, offline)", self.mode)?;
        writeln!(out, "host_id           {}", self.host_id)?;
        writeln!(out, "volume_id         {}", self.volume_id)?;
        writeln!(out, "generation        {}", self.generation)?;
        writeln!(out, "previous boot id  {}", self.previous_boot_id)?;
        writeln!(out, "files checked     {}", self.files_checked)?;
        for space in &self.spaces {
            writeln!(out, "space             {space}")?;
        }
        writeln!(out, "reason            {}", self.reason)?;
        writeln!(out, "plan_id           {}", self.plan_id)?;
        writeln!(out, "digest            {}", self.plan_digest)?;
        writeln!(out, "expires           {}", self.expires)?;
        writeln!(out)?;
        writeln!(
            out,
            "Run it with `restore run --mode {} --confirm-file <file>`, the claim unchanged.",
            self.mode
        )
    }
}

/// What a run answers.
#[derive(Serialize)]
struct RestoreReport {
    mode: String,
    host_id: String,
    generation: u64,
    previous_boot_id: String,
    plan_id: String,
    /// The emergency reset a `clone` ran.
    #[serde(skip_serializing_if = "Option::is_none")]
    reset: Option<ResetReport>,
    /// What a `dr` restore did to the producer runs (WP-7.7).
    #[serde(skip_serializing_if = "Option::is_none")]
    streams: Option<StreamsReport>,
    /// The `authority.tokens` keys a `dr` restore revoked (BUG-0400).
    #[serde(skip_serializing_if = "Option::is_none")]
    token_keys_revoked: Option<Vec<String>>,
    /// The Authority Plane's status lists a `dr` restore retired, so no entry is drawn twice.
    #[serde(skip_serializing_if = "Option::is_none")]
    status_lists_retired: Option<u64>,
    /// The spaces a `dr` restore leaves awaiting `restore reconcile`, `<plane_id> <identifier>
    /// after <security_seq>`: their Planes start not ready.
    #[serde(skip_serializing_if = "Option::is_none")]
    awaiting_reconcile: Option<Vec<String>>,
    /// The snapshot's spaces a `clone` restore retired, `<plane_id> <identifier>`: none starts.
    #[serde(skip_serializing_if = "Option::is_none")]
    spaces_retired: Option<Vec<String>>,
}

/// The producer runs a `dr` restore rolled over, and the forked streams it left to their operator.
#[derive(Serialize)]
struct StreamsReport {
    runs_rolled_over: u64,
    /// Each forked stream, `<plane>/<type> <resource>`, with the sequence it forked at.
    forked: Vec<String>,
}

impl Report for RestoreReport {
    fn render_terminal(&self, out: &mut dyn std::io::Write) -> std::io::Result<()> {
        writeln!(out, "Volume restored ({})", self.mode)?;
        writeln!(out, "host_id           {}", self.host_id)?;
        writeln!(out, "generation        {}", self.generation)?;
        writeln!(out, "previous boot id  {}", self.previous_boot_id)?;
        writeln!(out, "plan_id           {}", self.plan_id)?;
        writeln!(out)?;
        if let Some(reset) = &self.reset {
            reset.render_terminal(out)?;
            writeln!(out)?;
        }
        if let Some(streams) = &self.streams {
            writeln!(out, "runs rolled over  {}", streams.runs_rolled_over)?;
            for forked in &streams.forked {
                writeln!(out, "left forked       {forked}")?;
            }
            writeln!(out)?;
        }
        if let Some(revoked) = self
            .token_keys_revoked
            .as_ref()
            .filter(|kids| !kids.is_empty())
        {
            for kid in revoked {
                writeln!(out, "revoked           {kid}")?;
            }
            writeln!(
                out,
                "Every access token issued before the restore is refused: clients obtain new ones \
                 with their access keys, as the snapshot holds them."
            )?;
            writeln!(out)?;
        }
        if let Some(retired) = self.status_lists_retired {
            writeln!(out, "status lists      {retired} retired")?;
        }
        for space in self.awaiting_reconcile.iter().flatten() {
            writeln!(out, "awaits reconcile  {space}")?;
        }
        for space in self.spaces_retired.iter().flatten() {
            writeln!(out, "space retired     {space}")?;
        }
        writeln!(
            out,
            "{}",
            match self.mode.as_str() {
                "forensic" => {
                    "The server refuses to start on this volume: read it with the offline tools."
                }
                "clone" => {
                    "This volume is a new Host: no membership, lease, producer run or space of \
                     the snapshot's Host starts on it; its Planes start in new spaces."
                }
                _ => {
                    "The next start is a new incarnation of the same Host: a new boot id, and \
                     every remote task opens its session for a fresh lease. Before it, fence \
                     this Host's memberships on each coordinator (`host members fence`): the \
                     Host lost may still hold sessions there. An Authority or Control Plane \
                     serves only once `restore reconcile` has run."
                }
            }
        )
    }
}

/// Runs one `restore …` command.
pub fn restore_command(
    globals: &Globals,
    server_config: Option<&Path>,
    action: RestoreAction,
    trace: &Trace,
) -> Result<ExitCode, Failure> {
    // Read before the volume is held: a deployment whose backend keeps no volume is refused
    // with nothing touched (iteration 03, decision E5).
    config_of(server_config)?;
    match action {
        RestoreAction::Plan { mode, reason, out } => {
            plan(globals, server_config, mode_of(&mode)?, reason, &out, trace)?;
        }
        RestoreAction::Run { mode, confirm_file } => {
            run(
                globals,
                server_config,
                mode_of(&mode)?,
                confirm_file.as_deref(),
                trace,
            )?;
        }
    }
    Ok(ExitCode::from(EXIT_READY))
}

fn mode_of(text: &str) -> Result<Mode, Failure> {
    Mode::parse(text).ok_or_else(|| {
        Failure::usage(format!(
            "`{text}` is not a restore mode: dr, forensic or clone"
        ))
    })
}

pub(super) fn unhex16(text: &str) -> Option<[u8; 16]> {
    if text.len() != 32 || !text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0_u8; 16];
    for (index, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(text.get(index * 2..index * 2 + 2)?, 16).ok()?;
    }
    Some(out)
}

/// What the plan stores for the run to read back:
/// `<mode>\n<volume_id>\n<previous boot id>\n<the plan's boot id>`, the last the `BOOT` the plan's
/// own open of the identity recorded, which the run finds on the volume when nothing opened it since.
fn stored_target(
    mode: Mode,
    volume: &Volume,
    previous_boot_id: &[u8; 16],
    planned_boot_id: &[u8; 16],
) -> String {
    format!(
        "{}\n{}\n{}\n{}",
        mode.as_str(),
        volume.id_hex(),
        hex(previous_boot_id),
        hex(planned_boot_id)
    )
}

/// Refuses a volume already restored under its current claim, since a restore runs once per
/// fence, and a forensic volume to any mode but `forensic`: it is never served, so never made
/// servable by a later restore.
fn not_restored(held: &Volume, mode: Mode) -> Result<(), Failure> {
    let marked = restore::marked(held)
        .map_err(|error| Failure::unavailable(format!("reading the restore marker: {error}")))?;
    match marked {
        Some(marker) if marker.mode == Mode::Forensic && mode != Mode::Forensic => {
            Err(Failure::usage(format!(
                "the volume was restored for forensics and is never served: a `{}` restore starts \
                 from the snapshot itself",
                mode.as_str()
            )))
        }
        Some(marker) if marker.generation >= held.generation() => Err(Failure::usage(format!(
            "the volume was restored ({}) under the claim generation {}: raise it with \
             `volume claim` to restore again",
            marker.mode.as_str(),
            marker.generation
        ))),
        _ => Ok(()),
    }
}

/// The full integrity scan of `held` against its claim: every journal of the storage library and
/// every object tree the server verifies, and the layout of every space and of each space's
/// tenants. Any finding refuses the restore before it writes.
fn scan(held: &Volume, trace: &Trace) -> Result<u64, Failure> {
    use permguard_host::storage::verify::{self, Budget, Mode as ScanMode};
    // The trees the composed planes declare: the Control Plane's objects are the only ones.
    let trees = permguard_control_plane::plane::verified_trees();
    let mut report = verify::volume(
        held.root(),
        Some(held.generation()),
        &trees,
        ScanMode::Full,
        &mut Budget::unbounded(),
    )
    .map_err(|error| Failure::unavailable(format!("scanning the volume: {error}")))?;
    report
        .findings
        .extend(restore::layout_findings(held.root()));
    if !report.findings.is_empty() {
        let named: Vec<String> = report
            .findings
            .iter()
            .take(NAMED_FINDINGS)
            .map(|finding| format!("{}: {}", finding.path.display(), finding.what))
            .collect();
        return Err(Failure::unavailable(format!(
            "the volume holds {} damaged file(s); nothing was restored or repaired:\n{}",
            report.findings.len(),
            named.join("\n")
        )));
    }
    trace.say(format!(
        "{} files and {} bytes scanned, no finding",
        report.files_checked, report.bytes_read
    ));
    Ok(report.files_checked)
}

/// The spaces the registry of `held` holds, `<plane_id> <identifier>`, in plane id order.
fn registered(held: &Volume) -> Result<permguard_host::spaces::Spaces, Failure> {
    permguard_host::spaces::VolumeSpaces::new(held)
        .load()
        .map(Option::unwrap_or_default)
        .map_err(|error| Failure::unavailable(format!("reading the space registry: {error}")))
}

fn named(space: &permguard_host::spaces::Space) -> String {
    format!("{} {}", space.plane_id(), space.identifier())
}

/// The recovery key the configuration resolves, checked against the one the restored snapshot's
/// manifest binds (TS-5), before anything is written: a missing or wrong key, or from `production`
/// a manifest bound to none, stops the restore here. A volume without a prepared backup is a
/// crash-consistent snapshot, bound to no key, and is said so.
fn recovery_key_checked(
    held: &Volume,
    config: &permguard_core::Config,
    trace: &Trace,
) -> Result<(), Failure> {
    use permguard_host::operations::backup;

    let snapshot = backup::snapshot_manifest(held).map_err(|error| {
        Failure::unavailable(format!("reading the snapshot's manifest: {error}"))
    })?;
    let configured = permguard_offline::volume::recovery_key_id(config)
        .map_err(|error| Failure::usage(format!("--server-config: {error:#}")))?;
    backup::check_recovery_key(
        snapshot.as_ref(),
        configured.as_deref(),
        config.backup_recovery_key().is_some(),
        config.assurance().profile(),
    )
    .map_err(|refused| Failure::usage(refused.to_string()))?;
    match snapshot
        .as_ref()
        .map(|manifest| manifest.recovery_key_id.as_deref())
    {
        Some(Some(id)) => trace.say(format!("the snapshot's recovery key {id} is the configured one")),
        Some(None) => trace.say("the snapshot's manifest binds no recovery key"),
        None => trace.say(
            "no prepared backup on the volume: a crash-consistent snapshot, bound to no recovery key",
        ),
    }
    Ok(())
}

fn plan(
    globals: &Globals,
    server_config: Option<&Path>,
    mode: Mode,
    reason: String,
    out: &Path,
    trace: &Trace,
) -> Result<(), Failure> {
    use permguard_host::api::plans::{Issue, sign_plan};
    use permguard_host::operations::mutation::{Applied, Begin, Failure as Refused};
    use permguard_host::operations::plan::{PlanSigner, RESTORE};

    if reason.is_empty() || reason.len() > 256 || reason.chars().any(char::is_control) {
        return Err(Failure::usage(
            "--reason is printable text of 1 to 256 bytes",
        ));
    }
    let now = permguard_core::time::unix_now();
    let volume = volume_of(globals)?;
    let held = hold(&volume, trace)?;
    not_restored(&held, mode)?;
    // The fence first: the identity's open below records a new `BOOT`.
    let boot = restore::fence(&held).map_err(Failure::usage)?;
    let files_checked = scan(&held, trace)?;
    let spaces = registered(&held)?.iter().map(named).collect();
    let config = config_of(server_config)?;
    recovery_key_checked(&held, &config, trace)?;

    // The keys a restore needs before any writable transition: the identity and every ring,
    // through the configured custody.
    let custodian = custodian(&held, server_config)?;
    let opened = open_identity(&held, server_config)?;
    let mutations =
        Mutations::open_offline_as(&held, permguard_core::build::VERSION, Some(&opened)).map_err(
            |error| Failure::unavailable(format!("opening the mutation journal: {error}")),
        )?;
    mutations
        .recover(&permguard_host::identity::Identities(&opened))
        .and_then(|_| mutations.recover(&restore::Restores(&VolumeRestore(&held))))
        .map_err(|error| Failure::unavailable(format!("recovering: {error}")))?;
    let time = Arc::new(permguard_host::time::TimeGuard::system(
        config.time_max_clock_skew(),
    ));
    let rings =
        permguard_offline::volume::rings(&config, &held, opened.host_id(), None, &custodian, time)
            .map_err(|error| Failure::unavailable(format!("the key rings: {error:#}")))?;
    let signer = rings
        .iter()
        .find(|ring| ring.id() == permguard_host::keys::ring::HOST_OPERATIONS);
    let planner = planner();
    let previous_boot_id = hex(&boot.boot_id);
    let issued = sign_plan(
        signer.map(|ring| ring.as_ref() as &dyn PlanSigner),
        Issue {
            kind: RESTORE,
            internal: RESTORE,
            stored_target: stored_target(mode, &held, &boot.boot_id, &opened.boot_id()),
            target: held.id_hex(),
            revision: held.generation(),
            parameters: &[
                ("mode", mode.as_str()),
                ("previous_boot_id", previous_boot_id.as_str()),
                ("reason", reason.as_str()),
            ],
            principal: &planner,
        },
        opened.host_id(),
        false,
        now,
    )
    .map_err(|refusal| {
        let remedy = if signer.is_some() {
            "start the server once, which activates the ring's first key and records it"
        } else {
            "configure `operations.keys` in the server's configuration, `--server-config <file>`"
        };
        Failure::unavailable(format!("{}: {remedy}", refusal_text(&refusal)))
    })?;

    // The plans store, then the receipt file, so an `--out` already there records nothing; then
    // the plan.
    let replay = open_plans(&held, &mutations, now)?;
    write_new(out, &issued.envelope)?;
    let target = Some(format!("restore-plan:{}", mode.as_str()));
    let recorded = mutations.run(
        Begin {
            domain: restore::DOMAIN,
            operation: restore::PLAN,
            action: restore::AUDIT_PLANNED,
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
        &RestorePlan {
            mode: mode.as_str().to_owned(),
            host_id: opened.host_id_text(),
            volume_id: held.id_hex(),
            generation: held.generation(),
            previous_boot_id,
            files_checked,
            spaces,
            reason,
            plan_id: issued.plan.plan_id.clone(),
            plan_digest: issued.plan_digest,
            expires: permguard_host::api::rfc3339(issued.expires),
        },
        globals.output,
        trace,
    )?;
    // The lock lives as long as the volume; it is held until the process exits.
    std::mem::forget(held);
    Ok(())
}

fn run(
    globals: &Globals,
    server_config: Option<&Path>,
    mode: Mode,
    confirm_file: Option<&Path>,
    trace: &Trace,
) -> Result<(), Failure> {
    use permguard_host::operations::plan::RESTORE;

    let now = permguard_core::time::unix_now();
    let volume = volume_of(globals)?;
    let held = hold(&volume, trace)?;
    not_restored(&held, mode)?;
    // The scan before anything writes: opening the identity, the journal or the plans store does.
    scan(&held, trace)?;
    // The `BOOT` on the volume before this run's open of the identity records its own: the plan's,
    // unless a start or an offline open came since (BUG-0402).
    let found_boot = restore::previous_boot(&held).map_err(Failure::unavailable)?;
    let receipt = crate::confirm::read_bytes(
        confirm_file,
        "restore receipt",
        permguard_host::operations::plan::MAX_ENVELOPE_BYTES,
    )?;
    let config = config_of(server_config)?;
    // Again at the run: the configuration may have changed since the plan.
    recovery_key_checked(&held, &config, trace)?;
    let custodian = custodian(&held, server_config)?;
    let time = Arc::new(permguard_host::time::TimeGuard::system(
        config.time_max_clock_skew(),
    ));
    let mut opened = open_identity(&held, server_config)?;
    if let Some(found) = &found_boot {
        restore::put_back_boot(&held, found).map_err(Failure::unavailable)?;
    }
    if mode == Mode::Clone {
        let suite = permguard_host::identity::suite_of(&held)
            .map_err(|error| Failure::unavailable(format!("reading the identity: {error}")))?
            .unwrap_or(permguard_host::identity::Suite::Ed25519Sha256V1);
        let provisioner = permguard_offline::volume::provisioner(&custodian, &held, suite)
            .map_err(|error| Failure::unavailable(format!("{error:#}")))?;
        opened = opened.with_provisioner(provisioner);
    }
    let opened = Arc::new(opened);
    // One audit engine for the mutations and the checkpoints a clone's reset seals.
    let audit = Arc::new(audit_offline(&held, &opened, Some(&time))?);
    let mutations = Mutations::open(
        &held,
        Arc::clone(&audit) as Arc<dyn permguard_host::operations::mutation::Projection>,
        Arc::clone(&time),
    )
    .map_err(|error| Failure::unavailable(format!("opening the mutation journal: {error}")))?;
    // Each space's side of its memberships, as the snapshot holds them.
    let store = permguard_host::membership::Sides::open(&held)
        .map_err(|error| Failure::unavailable(format!("opening the memberships: {error}")))?;
    mutations
        .recover(&permguard_host::identity::Identities(&opened))
        .and_then(|_| {
            store.stores().into_iter().try_for_each(|side| {
                mutations
                    .recover(&permguard_host::membership::Memberships(side))
                    .map(|_| ())
            })
        })
        .and_then(|_| mutations.recover(&restore::Restores(&VolumeRestore(&held))))
        .map_err(|error| Failure::unavailable(format!("recovering: {error}")))?;

    // The receipt the plan step wrote, held in the plans store, neither run nor expired; the
    // volume and its claim as it bound them.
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
    .map_err(|refusal| {
        Failure::usage(format!(
            "--confirm-file {}: {}",
            confirm_file
                .map(|path| path.display().to_string())
                .unwrap_or_default(),
            refusal_text(&refusal)
        ))
    })?;
    if plan.kind != RESTORE || plan.operation != RESTORE {
        return Err(Failure::usage("--confirm-file is not a restore's receipt"));
    }
    let mut bound = plan.target.split('\n');
    let (Some(planned), Some(volume_id), Some(previous), Some(plan_boot), None) = (
        bound.next(),
        bound.next(),
        bound.next(),
        bound.next(),
        bound.next(),
    ) else {
        return Err(Failure::usage("--confirm-file is not a restore's receipt"));
    };
    let (Some(previous_boot_id), Some(plan_boot_id)) = (unhex16(previous), unhex16(plan_boot))
    else {
        return Err(Failure::usage("--confirm-file is not a restore's receipt"));
    };
    if planned != mode.as_str() {
        return Err(Failure::usage(format!(
            "the plan restores in `{planned}` mode, not `{}`",
            mode.as_str()
        )));
    }
    if volume_id != held.id_hex() {
        return Err(Failure::usage("the plan restores another volume"));
    }
    if plan.revision != held.generation() {
        return Err(Failure::usage(format!(
            "the plan proved the fence under the claim generation {}, the volume is held under \
             {}: plan again",
            plan.revision,
            held.generation()
        )));
    }
    // The fence the plan proved holds only while no one opened the volume under its claim since:
    // a start, or an offline open, recorded another `BOOT`, as `restore plan` would refuse.
    if found_boot.map(|boot| boot.boot_id) != Some(plan_boot_id) {
        return Err(Failure::usage(format!(
            "a start or an offline open recorded a boot on the volume under the claim generation \
             {} since the plan: raise it again with `volume claim` and plan again",
            held.generation()
        )));
    }
    // Every ring the server composes, through the configured custody, before anything changes:
    // the restore verifies its keys first.
    let rings = permguard_offline::volume::rings(
        &config,
        &held,
        opened.host_id(),
        Some(Arc::clone(&opened) as Arc<dyn permguard_host::keys::ring::Binder>),
        &custodian,
        Arc::clone(&time),
    )
    .map_err(|error| Failure::unavailable(format!("the key rings: {error:#}")))?;
    // A revocation an earlier run stopped inside is finished or undone before this one revokes.
    mutations
        .recover(&permguard_host::keys::ring::Rings(&rings))
        .map_err(|error| Failure::unavailable(format!("recovering: {error}")))?;

    let plan_id =
        unhex16(&plan.plan_id).ok_or_else(|| Failure::internal("the plan's id is not 16 bytes"))?;
    let spaces = registered(&held)?;
    // A `dr` keeps every space and its identifier; its Authority and Control Planes start not
    // ready, awaiting `restore reconcile` from the last `security_seq` the snapshot holds of each.
    let awaiting = match mode {
        Mode::Dr => restore::awaiting(&spaces, &mutations),
        Mode::Forensic | Mode::Clone => Vec::new(),
    };
    let awaiting_reconcile = (mode == Mode::Dr).then(|| {
        awaiting
            .iter()
            .filter_map(|space| {
                let held = spaces.get(space.plane_id)?;
                Some(format!(
                    "{} after {}",
                    named(held),
                    space
                        .last
                        .map_or_else(|| "none".to_owned(), |last| last.to_string())
                ))
            })
            .collect()
    });
    let marker = Marker {
        mode,
        at: now,
        generation: held.generation(),
        previous_boot_id,
        plan_id,
        awaiting,
    };
    // For `clone` the audit engine is the snapshot identity's: the marker's record names the Host
    // the volume was restored from.
    let record = || {
        restore::record(
            &mutations,
            &VolumeRestore(&held),
            &marker,
            Initiator::System(INITIATOR.to_owned()),
        )
        .map_err(|error| Failure::unavailable(format!("recording the restore: {error}")))
    };
    let consume = || {
        permguard_host::api::plans::consume_plan(&mutations, &replay, &planner, &plan)
            .map_err(|error| Failure::unavailable(format!("consuming the plan: {error}")))
    };
    // The producer runs roll over before the marker, which refuses a second run: a crash between
    // the two leaves the run to be done again, which rolls every stream over once more and leaves
    // an empty run behind each, harmless to every consumer (WP-7.7).
    let streams = match mode {
        Mode::Dr => Some(roll_over_streams(&held, &opened, &rings, &time)?),
        Mode::Forensic | Mode::Clone => None,
    };
    // The token keys too, before the marker: a crash between leaves the run to be done again,
    // which revokes the key the first run made active, one that never signed.
    let token_keys_revoked = match mode {
        Mode::Dr => Some(revoke_token_keys(&mutations, &rings)?),
        Mode::Forensic | Mode::Clone => None,
    };
    // The status lists too, before the marker: a run again finds them retired and retires none.
    let status_lists_retired = match mode {
        Mode::Dr => Some(retire_status_lists(&held, now)?),
        Mode::Forensic | Mode::Clone => None,
    };
    let mut spaces_retired = None;
    let reset = match mode {
        // The marker is the rest of the transition, so it comes next: a crash before the plan is
        // spent leaves the marker, which refuses a second run and, for `forensic`, every start.
        Mode::Dr | Mode::Forensic => {
            record()?;
            consume()?;
            None
        }
        // Spent before the identity changes; the marker records the reset once it is done.
        Mode::Clone => {
            consume()?;
            let done = emergency(&store, &mutations, &opened, &rings, &audit, now, trace)?;
            // No space of the snapshot starts on the new Host: each is retired before the marker,
            // which a run a crash interrupted reaches again.
            let retired = restore::retire_copied_spaces(&held).map_err(|error| {
                Failure::unavailable(format!("retiring the snapshot's spaces: {error}"))
            })?;
            spaces_retired = Some(retired.iter().map(named).collect());
            record()?;
            Some(done)
        }
    };
    render(
        &RestoreReport {
            mode: mode.as_str().to_owned(),
            host_id: reset.as_ref().map_or_else(
                || opened.host_id_text(),
                |done| permguard_host::identity::record::uuid_text(&done.reset.host_id),
            ),
            generation: held.generation(),
            previous_boot_id: hex(&previous_boot_id),
            plan_id: plan.plan_id.clone(),
            reset: reset.as_ref().map(|done| reset_report(done, &rings)),
            streams,
            token_keys_revoked,
            status_lists_retired,
            awaiting_reconcile,
            spaces_retired,
        },
        globals.output,
        trace,
    )?;
    std::mem::forget(held);
    Ok(())
}

/// Retires every status list of the Authority Plane the registry of `held` holds, in a `dr` restore
/// (`req1-iam-community.md` Restore and clone: a `dr` of the Authority Plane opens new status lists,
/// and no list entry is drawn twice). Answers how many: none on a Host that runs no Authority Plane,
/// or whose lists a run before this one retired.
fn retire_status_lists(held: &Volume, now: u64) -> Result<u64, Failure> {
    use permguard_authority_plane::tokens::TokenStore as _;
    use permguard_authority_plane::tokens::files::FileTokens;
    use permguard_host::storage::journal::Options;

    let state = permguard_host::spaces::state_at(
        held.root(),
        permguard_core::identifier::Kind::AuthorityPlane,
    )
    .map_err(|error| Failure::unavailable(format!("reading the space registry: {error}")))?;
    let Some(state) = state.filter(|state| state.is_dir()) else {
        return Ok(0);
    };
    let unavailable =
        |error: &dyn std::fmt::Display| Failure::unavailable(format!("the status lists: {error}"));
    let dir = permguard_host::storage::Dir::open(&state).map_err(|error| unavailable(&error))?;
    let (tokens, _) = FileTokens::open(&dir, held.journal_options(Options::default()))
        .map_err(|error| unavailable(&error))?;
    tokens
        .retire_every_list(INITIATOR, now)
        .map(|retired| retired as u64)
        .map_err(|error| unavailable(&error))
}

/// The producer streams a `dr` restore rolls over: the Data Plane's, the descriptors the server
/// registers (WP-7.7). A producer stream of any other descriptor refuses the restore before
/// anything is written.
fn rolled_over() -> [permguard_stream::engine::Descriptor; 2] {
    [
        permguard_decisions::stream::descriptor(),
        permguard_events::stream::descriptor(),
    ]
}

/// Rolls every producer run of the volume over (WP-7.7, owner decision of 2026-10-26): each ends
/// at its snapshot's last durable record and its successor opens under the boot id the restore's
/// identity open recorded. Every producer directory is read first: one of a stream this restore
/// does not know refuses it, nothing written.
/// Revokes every published key of `authority.tokens` in a `dr` restore (BUG-0400). The Host lost
/// may have issued tokens after the snapshot, and revoked some, that the restored Authority does
/// not know: neither can be revoked, or refused, one by one, so every token a key of the ring
/// signed is refused. The prepublished key goes too, which the Host lost may have activated and
/// signed with; the active one last, replaced by a key generated now. Answers the kids revoked.
fn revoke_token_keys(
    mutations: &Mutations,
    rings: &[Arc<permguard_host::keys::ring::Ring>],
) -> Result<Vec<String>, Failure> {
    use permguard_host::keys::record::State;
    use permguard_host::keys::ring::{AUDIT_REVOKED, AUTHORITY_TOKENS, DOMAIN, REVOKE_RUN};
    use permguard_host::operations::mutation::{Applied, Begin, Failure as Refused};

    let Some(ring) = rings
        .iter()
        .find(|ring| permguard_host::keys::ring::of_kind(ring.id(), AUTHORITY_TOKENS))
    else {
        return Ok(Vec::new());
    };
    let view = ring
        .view()
        .map_err(|error| Failure::unavailable(format!("reading `{AUTHORITY_TOKENS}`: {error}")))?;
    let mut published: Vec<_> = view
        .keys
        .into_iter()
        .filter(|key| key.state.is_published())
        .collect();
    published.sort_by_key(|key| key.state == State::Active);
    let mut revoked = Vec::with_capacity(published.len());
    for key in published {
        let target = Some(key.kid.clone());
        mutations
            .run(
                Begin {
                    domain: DOMAIN,
                    operation: REVOKE_RUN,
                    action: AUDIT_REVOKED,
                    initiator: Initiator::System(INITIATOR.to_owned()),
                    request: None,
                    target: target.clone(),
                },
                |applying| {
                    let transition = ring
                        .revoke(
                            applying,
                            &key.kid,
                            "a dr restore: the Host lost may have signed tokens after the snapshot",
                            None,
                            ring.epoch(),
                        )
                        .map_err(|error| Refused::Refused(error.to_string()))?;
                    Ok(Applied {
                        revision: transition.epoch,
                        target: target.clone(),
                        value: (),
                    })
                },
            )
            .map_err(|error| Failure::unavailable(format!("revoking `{}`: {error}", key.kid)))?;
        revoked.push(key.kid);
    }
    Ok(revoked)
}

fn roll_over_streams(
    held: &Volume,
    opened: &permguard_host::identity::Identity,
    rings: &[Arc<permguard_host::keys::ring::Ring>],
    time: &Arc<permguard_host::time::TimeGuard>,
) -> Result<StreamsReport, Failure> {
    use permguard_stream::engine::{STREAMS, Streams};

    // Each space's producer spools: `spaces/<plane_id>/streams/<type>/<version>/producer/`.
    let spaces = held.root().join(permguard_host::spaces::DIRECTORY);
    let mut found = Vec::new();
    for space in subdirs(&spaces)? {
        let root = spaces.join(&space).join(STREAMS);
        for stream_type in subdirs(&root)? {
            for version in subdirs(&root.join(&stream_type))? {
                let producers = root.join(&stream_type).join(&version).join("producer");
                if subdirs(&producers)?.is_empty() {
                    continue;
                }
                let known = rolled_over().iter().any(|descriptor| {
                    descriptor.stream_type == stream_type
                        && descriptor.version.to_string() == version
                });
                if !known {
                    return Err(Failure::unavailable(format!(
                        "the volume holds producer runs of `{stream_type}` version {version} in \
                         the space {space}, which this restore cannot roll over: nothing was \
                         changed"
                    )));
                }
                let plane_id = permguard_host::secrets::parse_uuid(&space)
                    .map(permguard_host::spaces::PlaneId::from_bytes)
                    .ok_or_else(|| {
                        Failure::unavailable(format!(
                            "`spaces/{space}` is no space: nothing was changed"
                        ))
                    })?;
                found.push((plane_id, stream_type.clone()));
            }
        }
    }
    if found.is_empty() {
        return Ok(StreamsReport {
            runs_rolled_over: 0,
            forked: Vec::new(),
        });
    }
    let operations = rings
        .iter()
        .find(|ring| ring.id() == permguard_host::keys::ring::HOST_OPERATIONS)
        .ok_or_else(|| Failure::internal("no `host.operations` ring was opened"))?;
    let engine = Streams::open(held, opened, Arc::clone(operations), Arc::clone(time))
        .map_err(|error| Failure::unavailable(format!("opening the streams: {error}")))?;
    let mut restored = Vec::new();
    for (space, stream_type) in found {
        let done = match stream_type.as_str() {
            "decisions" => engine
                .register_producer(
                    space,
                    permguard_decisions::stream::descriptor(),
                    permguard_decisions::stream::Codec,
                )
                .and_then(|producer| producer.succeed_restored()),
            _ => engine
                .register_producer(
                    space,
                    permguard_events::stream::descriptor(),
                    permguard_events::stream::Codec,
                )
                .and_then(|producer| producer.succeed_restored()),
        }
        .map_err(|error| {
            Failure::unavailable(format!(
                "rolling the `data/{stream_type}` runs over: {error}"
            ))
        })?;
        restored.push((stream_type, done));
    }
    Ok(StreamsReport {
        runs_rolled_over: restored
            .iter()
            .map(|(_, done)| done.rolled.len() as u64)
            .sum(),
        forked: restored
            .iter()
            .flat_map(|(stream_type, done)| {
                done.forked.iter().map(move |(resource, at_seq)| {
                    format!("data/{stream_type} {resource} at sequence {at_seq}")
                })
            })
            .collect(),
    })
}

/// The directory names below `path`, sorted; none when it does not exist.
fn subdirs(path: &Path) -> Result<Vec<String>, Failure> {
    let entries = match std::fs::read_dir(path) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => {
            return Err(Failure::unavailable(format!(
                "reading {}: {error}",
                path.display()
            )));
        }
    };
    let mut names = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|error| {
            Failure::unavailable(format!("reading {}: {error}", path.display()))
        })?;
        if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
            names.push(entry.file_name().to_string_lossy().into_owned());
        }
    }
    names.sort();
    Ok(names)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// WP-7.9: a boot id reads back from the hex the plan stores, and nothing else does.
    #[test]
    fn a_boot_id_reads_back_from_its_hex_only() {
        let id = [0xab_u8, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 0xff];
        assert_eq!(unhex16(&hex(&id)), Some(id));
        assert_eq!(unhex16(&hex(&id)[..30]), None);
        assert_eq!(unhex16(&format!("{}0", hex(&id))), None);
        assert_eq!(unhex16(&"g".repeat(32)), None);
        assert_eq!(unhex16(&"+1".repeat(16)), None);
    }
}
