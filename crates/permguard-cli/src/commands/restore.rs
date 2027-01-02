// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! `permguard restore plan|run` (WP-7.9; `req1-iam-community.md` Restore and clone): a snapshot
//! restored offline, the server stopped, every space of the Host with it, on a volume or on
//! `postgresql-s3` with the same semantics (One semantics on both backends).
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
//! | `dr`       | every space's producer runs rolled over (WP-7.7), what the Authority Plane publishes raised above the instant of the restore, its `authority.tokens` and `authority.trust` keys revoked and new ones in their place, its status lists retired, the marker naming the Authority and Control Planes' spaces awaiting reconcile, the plan spent |
//! | `forensic` | the marker, the plan spent                                                            |
//! | `clone`    | the plan spent, the snapshot's spaces retired, the offline emergency reset, the marker |
//!
//! Every step of a `dr` or `forensic` run is done again by a run a crash interrupted before the
//! marker, which refuses a second run. A `clone` run spends its plan first, so it records the
//! receipt it spent and each step it reaches (`restore::Spent`, D-1166): a run a crash stopped is
//! completed by `restore run` with the same receipt, which does only the steps left and records
//! itself as a resumption; until then nothing starts on the Host and no other plan runs on it. Before either step writes anything, the recovery key the configuration resolves must be the
//! one the snapshot's manifest binds (TS-5). A forensic volume is terminal: no later restore but a
//! forensic one, and no offline command that writes, works on it.
//!
//! On `postgresql-s3` (`--server-config` naming it) the database and the bucket are the snapshot,
//! restored by their own mechanisms, and the Host is opened from them ([`SharedBackend`]):
//!
//! | On a volume                                | On `postgresql-s3`                                 |
//! | ------------------------------------------ | -------------------------------------------------- |
//! | `LOCK` held, the claim generation proven   | the Host's lease taken by the plan, free or expired, held to the run's end; its generation bound in the plan |
//! | the snapshot's `BOOT`, none since the plan | the identity's last start, none since the plan     |
//! | the files' and the layout's scan           | the registry's and the tenant keys' scan           |
//! | `dr`: producer runs rolled over            | none: the shared backend keeps no producer run (E6) |
//! | `clone`: every directory of `spaces/` gone | every row keyed by a copied space and its objects in the bucket gone |
//!
//! On both, the recovery key is checked against the manifest of the newest backup still prepared
//! in the snapshot, the barrier it was taken in: on `postgresql-s3` the row the restored database
//! keeps of it. A barrier the snapshot holds is lowered by the plan, under the fence: no instance
//! of the restored Host prepared it, as a volume's barrier goes with its process.

use permguard_core::encoding::hex;
use permguard_core::identifier::{PermguardId, read_hex};
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;

use serde::Serialize;

use permguard_host::operations::journal::Initiator;
use permguard_host::operations::mutation::Mutations;
use permguard_host::platform::VolumePlatform;
use permguard_host::restore::{self, Marker, Mode, Spent, Step, VolumeRestore};
use permguard_host::spaces::SpaceStore as _;
use permguard_host_core::storage::volume::Volume;

use super::host::{
    INITIATOR, ResetReport, audit_offline, custodian, emergency, hold, open_identity, open_plans,
    refusal_text, reset_report, resumed_report, volume_of,
};
use super::offline_ops::{offline_config, planner};
#[cfg(feature = "shared-backend")]
use super::shared::SharedBackend;
use crate::args::{Globals, RestoreAction};
use crate::failure::{EXIT_READY, Failure};
use crate::new_file::NewFile;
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
    /// The volume restored.
    #[serde(skip_serializing_if = "Option::is_none")]
    volume_id: Option<String>,
    /// The deployment restored, on `postgresql-s3`: the id its database keeps.
    #[serde(skip_serializing_if = "Option::is_none")]
    deployment: Option<String>,
    /// The generation the fence was proven under, which the run requires: the volume's claim
    /// generation, or the Host's lease generation on `postgresql-s3`.
    generation: u64,
    /// The boot id of the snapshot's last start.
    previous_boot_id: String,
    /// The volume's files the scan checked.
    #[serde(skip_serializing_if = "Option::is_none")]
    files_checked: Option<u64>,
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
        if let Some(volume_id) = &self.volume_id {
            writeln!(out, "volume_id         {volume_id}")?;
        }
        if let Some(deployment) = &self.deployment {
            writeln!(out, "deployment        {deployment}")?;
        }
        writeln!(out, "generation        {}", self.generation)?;
        writeln!(out, "previous boot id  {}", self.previous_boot_id)?;
        if let Some(files_checked) = self.files_checked {
            writeln!(out, "files checked     {files_checked}")?;
        }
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
            "Run it with `restore run --mode {} --confirm-file <file>`, the fence unchanged.",
            self.mode
        )
    }
}

/// What a run answers.
#[derive(Serialize)]
struct RestoreReport {
    mode: String,
    /// The deployment restored, on `postgresql-s3`.
    #[serde(skip_serializing_if = "Option::is_none")]
    deployment: Option<String>,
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
    /// The `authority.trust` keys a `dr` restore revoked.
    #[serde(skip_serializing_if = "Option::is_none")]
    trust_keys_revoked: Option<Vec<String>>,
    /// The number the epochs of both key sets and the revision of the Identity Sources go on above
    /// after a `dr` restore: its instant, in milliseconds.
    #[serde(skip_serializing_if = "Option::is_none")]
    published_above: Option<u64>,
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
    /// The step a `clone` run a crash stopped had reached, when this run resumed it (D-1166).
    #[serde(skip_serializing_if = "Option::is_none")]
    resumed_after: Option<String>,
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
        match &self.deployment {
            Some(deployment) => writeln!(out, "Deployment {deployment} restored ({})", self.mode)?,
            None => writeln!(out, "Volume restored ({})", self.mode)?,
        }
        writeln!(out, "host_id           {}", self.host_id)?;
        writeln!(out, "generation        {}", self.generation)?;
        writeln!(out, "previous boot id  {}", self.previous_boot_id)?;
        writeln!(out, "plan_id           {}", self.plan_id)?;
        if let Some(step) = &self.resumed_after {
            writeln!(out, "resumed after     {step}")?;
        }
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
                 with their credentials."
            )?;
            writeln!(out)?;
        }
        for kid in self.trust_keys_revoked.iter().flatten() {
            writeln!(out, "revoked           {kid}")?;
        }
        if let Some(above) = self.published_above {
            writeln!(out, "published above   {above}")?;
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
                    "The server refuses to start on what was restored: read it with the offline \
                     tools."
                }
                "clone" => {
                    "What was restored is a new Host: no membership, lease, producer run or space \
                     of the snapshot's Host starts on it; its Planes start in new spaces."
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
    // Read before the volume is held: a configuration that requires dual control refuses a plan
    // and a run with nothing touched, while reconcile proves under it and asks a second operator
    // only to accept a risk (D-890); one on `postgresql-s3` restores its database and its bucket.
    let config = match &action {
        RestoreAction::Reconcile { .. } => super::offline_ops::server_config_of(server_config)?,
        _ => offline_config(server_config)?,
    };
    if !config.storage_backend().has_volume() {
        #[cfg(feature = "shared-backend")]
        match action {
            RestoreAction::Plan { mode, reason, out } => {
                plan_shared(globals, server_config, mode_of(&mode)?, reason, &out, trace)?;
            }
            RestoreAction::Reconcile {
                approve,
                keys,
                accept_risk,
                operator,
            } => {
                let settling = reconcile_settling(&config, approve, accept_risk, operator)?;
                super::reconcile::reconcile_shared(globals, server_config, &keys, settling, trace)?;
            }
            RestoreAction::Run { mode, confirm_file } => {
                run_shared(
                    globals,
                    server_config,
                    mode_of(&mode)?,
                    confirm_file.as_deref(),
                    trace,
                )?;
            }
        }
        #[cfg(not(feature = "shared-backend"))]
        return Err(super::shared::unsupported(&config));
        #[cfg(feature = "shared-backend")]
        return Ok(ExitCode::from(EXIT_READY));
    }
    match action {
        RestoreAction::Plan { mode, reason, out } => {
            plan(globals, server_config, mode_of(&mode)?, reason, &out, trace)?;
        }
        RestoreAction::Reconcile {
            approve,
            keys,
            accept_risk,
            operator,
        } => {
            let settling = reconcile_settling(&config, approve, accept_risk, operator)?;
            super::reconcile::reconcile_command(globals, server_config, &keys, settling, trace)?;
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

/// Refuses a Host already restored under the fence `generation`, since a restore runs once per
/// fence, and a forensic one to any mode but `forensic`: it is never served, so never made
/// servable by a later restore. `again` says how a new fence is raised.
fn not_restored(
    marked: Option<&Marker>,
    generation: u64,
    mode: Mode,
    again: &str,
) -> Result<(), Failure> {
    match marked {
        Some(marker) if marker.mode == Mode::Forensic && mode != Mode::Forensic => {
            Err(Failure::usage(format!(
                "the Host was restored for forensics and is never served: a `{}` restore starts \
                 from the snapshot itself",
                mode.as_str()
            )))
        }
        Some(marker) if marker.generation >= generation => Err(Failure::usage(format!(
            "the Host was restored ({}) under the fence generation {}: {again} to restore again",
            marker.mode.as_str(),
            marker.generation
        ))),
        _ => Ok(()),
    }
}

/// Refuses any plan or run on a Host a `clone` run left under way, but the run of that run's own
/// receipt, which completes it (D-1166).
fn no_clone_under_way(store: &dyn restore::RestoreStore) -> Result<(), Failure> {
    match restore::under_way(store).map_err(Failure::unavailable)? {
        Some(spent) => Err(under_way_refusal(&spent)),
        None => Ok(()),
    }
}

/// What every restore but the completion of `spent` is answered.
fn under_way_refusal(spent: &Spent) -> Failure {
    Failure::usage(format!(
        "a `clone` restore of this Host stopped after it spent its plan {} at the step `{}`: \
         only `restore run --mode clone` with that plan's receipt runs on it, and completes it",
        hex(&spent.plan_id),
        spent.step.as_str()
    ))
}

/// Whether this run, of `mode` with `receipt`, completes the `clone` run `spent`: only the same
/// receipt does, as `clone`, under a fence that never went back.
fn resumable(spent: &Spent, mode: Mode, receipt: &[u8], generation: u64) -> Result<(), Failure> {
    if mode != Mode::Clone || Spent::digest(receipt) != spent.receipt {
        return Err(under_way_refusal(spent));
    }
    if generation < spent.generation {
        return Err(Failure::usage(format!(
            "the fence generation {generation} is below the {} the `clone` run began under",
            spent.generation
        )));
    }
    Ok(())
}

/// [`not_restored`] for the volume `held`, under its claim: the marker of an earlier restore it holds.
fn volume_not_restored(held: &Volume, mode: Mode) -> Result<Option<Marker>, Failure> {
    no_clone_under_way(&VolumeRestore(held))?;
    let marked = restore::marked(held)
        .map_err(|error| Failure::unavailable(format!("reading the restore marker: {error}")))?;
    not_restored(
        marked.as_ref(),
        held.generation(),
        mode,
        "raise the claim with `volume claim`",
    )?;
    Ok(marked)
}

/// Refuses a plan whose reason is not printable text of 1 to 256 bytes.
fn reason_checked(reason: &str) -> Result<(), Failure> {
    if reason.is_empty() || reason.len() > 256 || reason.chars().any(char::is_control) {
        return Err(Failure::usage(
            "--reason is printable text of 1 to 256 bytes",
        ));
    }
    Ok(())
}

/// The refusal of a scan that found `findings` in `what`, each a damaged `item`, the first of them
/// named: nothing was restored.
fn damaged(what: &str, item: &str, findings: &[String]) -> Failure {
    Failure::unavailable(format!(
        "{what} holds {} damaged {item}(s); nothing was restored or repaired:\n{}",
        findings.len(),
        findings
            .iter()
            .take(NAMED_FINDINGS)
            .cloned()
            .collect::<Vec<_>>()
            .join("\n")
    ))
}

/// The full integrity scan of `held` against its claim: every journal of the storage library and
/// every object tree the server verifies, and the layout of every space and of each space's
/// tenants. Any finding refuses the restore before it writes.
fn scan(held: &Volume, trace: &Trace) -> Result<u64, Failure> {
    use permguard_host_core::storage::verify::{self, Budget, Mode as ScanMode};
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
        let found: Vec<String> = report
            .findings
            .iter()
            .map(|finding| format!("{}: {}", finding.path.display(), finding.what))
            .collect();
        return Err(damaged("the volume", "file", &found));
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

/// What the snapshot knew of the trails of a space, from the restored Host's `audit` and what it
/// holds acknowledged, `shipped`: `None`, said, for a space whose trails do not read, which is
/// restored all the same and is `recovery_uncertain` until its risk is accepted.
fn known_of(
    audit: &permguard_host::audit::Engine,
    shipped: &Result<permguard_host::audit::ship::Shipped, String>,
    trace: &Trace,
) -> impl Fn(permguard_host_core::ids::PlaneId) -> Option<Vec<restore::reconcile::Known>> {
    move |space| {
        shipped
            .as_ref()
            .map_err(Clone::clone)
            .and_then(|shipped| restore::reconcile::known_trails(audit, space, shipped))
            .inspect_err(|error| {
                trace.say(format!(
                    "what the snapshot knew of the audit trails of the space {space} does not \
                     read, so `restore reconcile` will prove nothing of it: {error}"
                ));
            })
            .ok()
    }
}

/// The Audit Plane the platform record in `store`, the snapshot's, names as active, for a `dr` to
/// record: `None`, said, when it does not read.
fn shipped_to(
    store: &dyn permguard_host::platform::PlatformStore,
    mode: Mode,
    trace: &Trace,
) -> Option<PermguardId> {
    if mode != Mode::Dr {
        return None;
    }
    let record = store
        .load()
        .inspect_err(|error| {
            trace.say(format!(
                "the platform record of the snapshot does not read, so `restore reconcile` will \
                 prove nothing while an Audit Plane does not answer: {error}"
            ));
        })
        .ok()
        .flatten();
    record.map(|record| record.audit().identifier.clone())
}

/// The spaces a `dr` leaves awaiting reconcile, `<plane_id> <identifier> after <number>`, and which
/// of them, the Host's own included, reconcile will prove nothing of.
fn left_awaiting(
    awaiting: &[restore::Awaiting],
    spaces: &permguard_host::spaces::Spaces,
) -> Vec<String> {
    let mut left = Vec::new();
    for space in awaiting {
        let name = match spaces.get(space.plane_id) {
            Some(held) => named(held),
            // The Host's own, no Plane, is said only when something is wrong with it.
            None if space.trails.is_none() => "the Host's own space".to_owned(),
            None => continue,
        };
        let last = space
            .last
            .map_or("none".to_owned(), |last| last.to_string());
        let unread = match space.trails {
            Some(_) => "",
            None => ", its audit trails unread: recovery_uncertain",
        };
        left.push(format!("{name} after {last}{unread}"));
    }
    left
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
    let snapshot =
        permguard_host::operations::backup::snapshot_manifest(held).map_err(|error| {
            Failure::unavailable(format!("reading the snapshot's manifest: {error}"))
        })?;
    if snapshot.is_none() {
        trace.say(
            "no prepared backup on the volume: a crash-consistent snapshot, bound to no recovery key",
        );
    }
    key_bound(snapshot.as_ref(), config, trace)
}

/// The recovery key the configuration resolves, checked against the one `snapshot`, the restored
/// manifest when there is one, binds (TS-5): from `production` a restore resolves it whether or
/// not a manifest binds one.
fn key_bound(
    snapshot: Option<&permguard_host::operations::backup::SnapshotManifest>,
    config: &permguard_core::Config,
    trace: &Trace,
) -> Result<(), Failure> {
    use permguard_host::operations::backup;

    let configured = permguard_offline::volume::recovery_key_id(config)
        .map_err(|error| Failure::usage(format!("--server-config: {error:#}")))?;
    backup::check_recovery_key(
        snapshot,
        configured.as_deref(),
        config.backup_recovery_key().is_some(),
        config.assurance().profile(),
    )
    .map_err(|refused| Failure::usage(refused.to_string()))?;
    match snapshot.map(|manifest| manifest.recovery_key_id.as_deref()) {
        Some(Some(id)) => trace.say(format!(
            "the snapshot's recovery key {id} is the configured one"
        )),
        Some(None) => trace.say("the snapshot's manifest binds no recovery key"),
        None => {}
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

    reason_checked(&reason)?;
    // First of all, so an `--out` already there changes and records nothing.
    let reserved = NewFile::claim(out)?;
    let now = permguard_core::time::unix_now();
    let volume = volume_of(globals)?;
    let held = hold(&volume, trace)?;
    volume_not_restored(&held, mode)?;
    // The fence first: the identity's open below records a new `BOOT`.
    let boot = restore::fence(&held).map_err(Failure::usage)?;
    let files_checked = scan(&held, trace)?;
    let spaces = registered(&held)?.iter().map(named).collect();
    let config = offline_config(server_config)?;
    recovery_key_checked(&held, &config, trace)?;

    // The keys a restore needs before any writable transition: the identity and every ring,
    // through the configured custody.
    let custodian = custodian(&held, server_config)?;
    let opened = open_identity(&held, server_config)?;
    let mutations = Mutations::open_offline_as(
        &held,
        permguard_host::membership::registry(),
        permguard_core::build::VERSION,
        Some(&opened),
    )
    .map_err(|error| Failure::unavailable(format!("opening the mutation journal: {error}")))?;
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
        .find(|ring| ring.id() == permguard_host_core::rings::HOST_OPERATIONS);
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

    // The plans store, then the receipt file, so a receipt the disk refuses records nothing; then
    // the plan.
    let replay = open_plans(&held, &mutations, now)?;
    reserved.fill(&issued.envelope)?;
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
            host_id: opened.host_id().hyphenated(),
            volume_id: Some(held.id_hex()),
            deployment: None,
            generation: held.generation(),
            previous_boot_id,
            files_checked: Some(files_checked),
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
    let receipt = crate::confirm::read_bytes(
        confirm_file,
        "restore receipt",
        permguard_host::operations::plan::MAX_ENVELOPE_BYTES,
    )?;
    // A `clone` run a crash stopped once its receipt was spent: completed by this run, of the same
    // receipt, or nothing runs (D-1166). The volume was scanned before that run wrote anything,
    // and since holds only what it wrote, a retirement it stopped inside among them.
    if let Some(spent) = restore::under_way(&VolumeRestore(&held)).map_err(Failure::unavailable)? {
        resumable(&spent, mode, &receipt, held.generation())?;
        let config = offline_config(server_config)?;
        recovery_key_checked(&held, &config, trace)?;
        let resumed_after = spent.step.as_str().to_owned();
        let cloned = resume_clone(&held, server_config, &config, spent, now, trace)?;
        render(
            &cloned.report(None, held.generation(), Some(resumed_after)),
            globals.output,
            trace,
        )?;
        std::mem::forget(held);
        return Ok(());
    }
    let marked = volume_not_restored(&held, mode)?;
    // The scan before anything writes: opening the identity, the journal or the plans store does.
    scan(&held, trace)?;
    // The `BOOT` on the volume before this run's open of the identity records its own: the plan's,
    // unless a start or an offline open came since (BUG-0402).
    let found_boot = restore::previous_boot(&held).map_err(Failure::unavailable)?;
    let config = offline_config(server_config)?;
    // Again at the run: the configuration may have changed since the plan.
    recovery_key_checked(&held, &config, trace)?;
    let custodian = custodian(&held, server_config)?;
    let time = Arc::new(permguard_host::time::TimeGuard::system(
        config.time_max_clock_skew(),
    ));
    let RunHost {
        identity: opened,
        audit,
        mutations,
        sides: store,
    } = run_host(&held, server_config, &time, None)?;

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
    let (Some(previous_boot_id), Some(plan_boot_id)) = (read_hex(previous), read_hex(plan_boot))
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

    let plan_id = read_hex(&plan.plan_id)
        .ok_or_else(|| Failure::internal("the plan's id is not 16 bytes"))?;
    // A `clone` spends its plan before anything changes, the receipt and each step it reaches
    // recorded, so a run a crash stops is completed by the same receipt (D-1166).
    if mode == Mode::Clone {
        let spent = Spent {
            plan_id,
            receipt: Spent::digest(&receipt),
            generation: held.generation(),
            host_id: opened.host_id(),
            previous_boot_id,
            step: Step::Spent,
            resumed: 0,
            at: now,
        };
        progressed(&mutations, &held, &spent, restore::AUDIT_SPENT)?;
        permguard_host::api::plans::consume_plan(&mutations, &replay, &planner, &plan)
            .map_err(|error| Failure::unavailable(format!("consuming the plan: {error}")))?;
        let (spent, retired) = retire_spent(&held, &mutations, spent)?;
        // What was opened over the snapshot's spaces ends with them: the rest of the run opens the
        // Host as the retirement left it.
        drop((rings, replay, mutations, store, audit, opened));
        let mut cloned = finish_clone(&held, server_config, &config, spent, false, now, trace)?;
        cloned.retired = Some(retired);
        render(
            &cloned.report(None, held.generation(), None),
            globals.output,
            trace,
        )?;
        std::mem::forget(held);
        return Ok(());
    }
    let spaces = registered(&held)?;
    // A `dr` keeps every space and its identifier; its Authority and Control Planes start not
    // ready, awaiting `restore reconcile` from the last `security_seq` the snapshot holds of each.
    let awaiting = match mode {
        Mode::Dr => {
            use permguard_host::audit::ship::{ShippedStore as _, VolumeShipped};
            let shipped = VolumeShipped::new(held.root()).load();
            restore::awaiting(
                &spaces,
                &super::offline_ops::plane_rules(),
                |space| mutations.last_security_seq(space),
                known_of(&audit, &shipped, trace),
                marked.as_ref(),
            )
        }
        Mode::Forensic | Mode::Clone => Vec::new(),
    };
    let awaiting_reconcile = (mode == Mode::Dr).then(|| left_awaiting(&awaiting, &spaces));
    let marker = Marker {
        mode,
        at: now,
        generation: held.generation(),
        previous_boot_id,
        plan_id,
        awaiting,
        settled: Vec::new(),
        plans: Vec::new(),
        audit_plane: shipped_to(&VolumePlatform::new(held.root()), mode, trace),
    };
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
    // What the Authority Plane publishes too, before the marker: a crash between leaves the run to
    // be done again, which revokes the keys the first run made active, which never signed.
    let published = match mode {
        Mode::Dr => Some(publish_anew(&mutations, &rings, &time, |floors| {
            let registry = permguard_host::spaces::VolumeSpaces::new(&held);
            registry.store(&spaces.clone().above(floors))
        })?),
        Mode::Forensic | Mode::Clone => None,
    };
    // The status lists too, before the marker: a run again finds them retired and retires none.
    let status_lists_retired = match mode {
        Mode::Dr => Some(retire_status_lists(&held, now)?),
        Mode::Forensic | Mode::Clone => None,
    };
    // The marker is the rest of the transition, so it comes next: a crash before the plan is
    // spent leaves the marker, which refuses a second run and, for `forensic`, every start.
    record()?;
    consume()?;
    render(
        &RestoreReport {
            mode: mode.as_str().to_owned(),
            deployment: None,
            host_id: opened.host_id().hyphenated(),
            generation: held.generation(),
            previous_boot_id: hex(&previous_boot_id),
            plan_id: plan.plan_id.clone(),
            reset: None,
            streams,
            published_above: published.as_ref().and_then(|published| published.above),
            token_keys_revoked: published.as_ref().map(|published| published.tokens.clone()),
            trust_keys_revoked: published.map(|published| published.trust),
            status_lists_retired,
            awaiting_reconcile,
            spaces_retired: None,
            resumed_after: None,
        },
        globals.output,
        trace,
    )?;
    std::mem::forget(held);
    Ok(())
}

/// The Host of `held` opened for a restore's run, which is no incarnation: its identity, the
/// `BOOT` found before the open put back; one audit engine for the mutations and the checkpoints
/// a clone's reset seals; the mutation journal; each space's side of its memberships; every
/// operation a crash left open resolved.
struct RunHost {
    identity: Arc<permguard_host::identity::Identity>,
    audit: Arc<permguard_host::audit::Engine>,
    mutations: Mutations,
    sides: permguard_host::membership::Sides,
}

fn run_host(
    held: &Volume,
    server_config: Option<&Path>,
    time: &Arc<permguard_host::time::TimeGuard>,
    provisioner: Option<permguard_host::identity::reset::Provisioner>,
) -> Result<RunHost, Failure> {
    let found = restore::previous_boot(held).map_err(Failure::unavailable)?;
    let mut identity = open_identity(held, server_config)?;
    if let Some(found) = &found {
        restore::put_back_boot(held, found).map_err(Failure::unavailable)?;
    }
    if let Some(provisioner) = provisioner {
        identity = identity.with_provisioner(provisioner);
    }
    let identity = Arc::new(identity);
    let audit = Arc::new(audit_offline(held, &identity, Some(time))?);
    let mutations = Mutations::open(
        held,
        Arc::clone(&audit) as Arc<dyn permguard_host::operations::mutation::Projection>,
        Arc::clone(time),
    )
    .map_err(|error| Failure::unavailable(format!("opening the mutation journal: {error}")))?;
    let sides = permguard_host::membership::Sides::open(held)
        .map_err(|error| Failure::unavailable(format!("opening the memberships: {error}")))?;
    mutations
        .recover(&permguard_host::identity::Identities(&identity))
        .and_then(|_| {
            sides.stores().into_iter().try_for_each(|side| {
                mutations
                    .recover(&permguard_host::membership::Memberships(side))
                    .map(|_| ())
            })
        })
        .and_then(|_| mutations.recover(&restore::Restores(&VolumeRestore(held))))
        .map_err(|error| Failure::unavailable(format!("recovering: {error}")))?;
    Ok(RunHost {
        identity,
        audit,
        mutations,
        sides,
    })
}

/// Records `spent` on `held` as the run's operation, audited `action`.
fn progressed(
    mutations: &dyn permguard_host::operations::mutation::Engine,
    held: &Volume,
    spent: &Spent,
    action: &'static str,
) -> Result<(), Failure> {
    restore::progress(
        mutations,
        &VolumeRestore(held),
        spent,
        action,
        Initiator::System(INITIATOR.to_owned()),
    )
    .map_err(|error| Failure::unavailable(format!("recording the `clone` run: {error}")))
}

/// The first step of a `clone` run once its receipt is spent: every space of the snapshot
/// retired, then the step recorded. Answers the run advanced and the spaces the registry held.
fn retire_spent(
    held: &Volume,
    mutations: &dyn permguard_host::operations::mutation::Engine,
    mut spent: Spent,
) -> Result<(Spent, Vec<String>), Failure> {
    // No space of the snapshot starts on the new Host: each goes before the identity is reset,
    // so no state the run stops in holds them under another Host identity.
    let retired = restore::retire_copied_spaces(held).map_err(|error| {
        Failure::unavailable(format!("retiring the snapshot's spaces: {error}"))
    })?;
    spent.step = Step::SpacesRetired;
    progressed(mutations, held, &spent, restore::AUDIT_PROGRESSED)?;
    Ok((spent, retired.iter().map(named).collect()))
}

/// What a `clone` run did, done or resumed.
struct Cloned {
    spent: Spent,
    host_id: String,
    reset: Option<ResetReport>,
    retired: Option<Vec<String>>,
}

impl Cloned {
    fn report(
        self,
        deployment: Option<String>,
        generation: u64,
        resumed_after: Option<String>,
    ) -> RestoreReport {
        RestoreReport {
            mode: Mode::Clone.as_str().to_owned(),
            deployment,
            host_id: self.host_id,
            generation,
            previous_boot_id: hex(&self.spent.previous_boot_id),
            plan_id: hex(&self.spent.plan_id),
            reset: self.reset,
            streams: None,
            token_keys_revoked: None,
            trust_keys_revoked: None,
            published_above: None,
            status_lists_retired: None,
            awaiting_reconcile: None,
            spaces_retired: Some(self.retired.unwrap_or_default()),
            resumed_after,
        }
    }
}

/// `restore run` of the receipt a stopped `clone` run spent (D-1166): the steps after the one it
/// recorded, once each, under the approvals its plan carried, recorded as a resumption.
fn resume_clone(
    held: &Volume,
    server_config: Option<&Path>,
    config: &permguard_core::Config,
    mut spent: Spent,
    now: u64,
    trace: &Trace,
) -> Result<Cloned, Failure> {
    trace.say(format!(
        "resuming the `clone` run of plan {}, stopped after the step `{}`",
        hex(&spent.plan_id),
        spent.step.as_str()
    ));
    if spent.step == Step::Spent {
        // Nothing but the plan changed: the Host opens as the snapshot held it.
        let time = Arc::new(permguard_host::time::TimeGuard::system(
            config.time_max_clock_skew(),
        ));
        let host = run_host(held, server_config, &time, None)?;
        // The plans store's operation a crash left open resolved before any other runs.
        let replay = open_plans(held, &host.mutations, now)?;
        spent.resumed += 1;
        progressed(&host.mutations, held, &spent, restore::AUDIT_RESUMED)?;
        // The plan, spent before anything else unless the run stopped between the two.
        if let Some((plan, false)) = replay
            .find(&hex(&spent.plan_id))
            .map_err(|error| Failure::unavailable(format!("reading the plans: {error}")))?
        {
            permguard_host::api::plans::consume_plan(&host.mutations, &replay, &planner(), &plan)
                .map_err(|error| Failure::unavailable(format!("consuming the plan: {error}")))?;
        }
        let (spent, retired) = retire_spent(held, &host.mutations, spent)?;
        // What was opened over the snapshot's spaces ends with them.
        drop((replay, host));
        let mut cloned = finish_clone(held, server_config, config, spent, false, now, trace)?;
        cloned.retired = Some(retired);
        return Ok(cloned);
    }
    finish_clone(held, server_config, config, spent, true, now, trace)
}

/// The steps of a `clone` run once the snapshot's spaces are retired (D-1166): the identity reset,
/// completed when a crash stopped it inside, then the marker. `resumption` records this run as one
/// that resumed `spent`.
fn finish_clone(
    held: &Volume,
    server_config: Option<&Path>,
    config: &permguard_core::Config,
    mut spent: Spent,
    resumption: bool,
    now: u64,
    trace: &Trace,
) -> Result<Cloned, Failure> {
    use permguard_host::identity;

    let custodian = custodian(held, server_config)?;
    let time = Arc::new(permguard_host::time::TimeGuard::system(
        config.time_max_clock_skew(),
    ));
    let suite = identity::suite_of(held)
        .map_err(|error| Failure::unavailable(format!("reading the identity: {error}")))?
        .unwrap_or(identity::Suite::Ed25519Sha256V1);
    let provisioner = permguard_offline::volume::provisioner(&custodian, held, suite)
        .map_err(|error| Failure::unavailable(format!("{error:#}")))?;
    // A reset a crash stopped, begun only once the spaces were retired, is completed first: no
    // identity opens while one is under way.
    let mut reset = None;
    if let Some(old) = identity::reset::marked(held)
        .map_err(|error| Failure::unavailable(format!("reading the identity: {error}")))?
    {
        let rings = permguard_offline::volume::rings(
            config,
            held,
            old,
            None,
            &custodian,
            Arc::clone(&time),
        )
        .map_err(|error| Failure::unavailable(format!("the key rings: {error:#}")))?;
        let mutations = Mutations::open_offline_as(
            held,
            permguard_host::membership::registry(),
            permguard_core::build::VERSION,
            None,
        )
        .map_err(|error| Failure::unavailable(format!("opening the mutation journal: {error}")))?;
        let resumed = identity::reset::resume_run(
            &mutations,
            held,
            &provisioner,
            &rings,
            suite,
            Initiator::System(INITIATOR.to_owned()),
            now,
        )
        .map_err(|error| Failure::unavailable(format!("completing the reset: {error}")))?
        .ok_or_else(|| Failure::internal("the reset under way was completed meanwhile"))?;
        trace.say("the identity reset the run stopped inside was completed");
        reset = Some(resumed_report(resumed, &rings));
    }
    let host = run_host(held, server_config, &time, Some(provisioner))?;
    let rings = permguard_offline::volume::rings(
        config,
        held,
        host.identity.host_id(),
        Some(Arc::clone(&host.identity) as Arc<dyn permguard_host::keys::ring::Binder>),
        &custodian,
        Arc::clone(&time),
    )
    .map_err(|error| Failure::unavailable(format!("the key rings: {error:#}")))?;
    host.mutations
        .recover(&permguard_host::keys::ring::Rings(&rings))
        .map_err(|error| Failure::unavailable(format!("recovering: {error}")))?;
    if resumption {
        spent.resumed += 1;
        progressed(&host.mutations, held, &spent, restore::AUDIT_RESUMED)?;
    }
    let mut host_id = host.identity.host_id().hyphenated();
    if spent.step < Step::IdentityReset {
        if host.identity.host_id() == spent.host_id {
            let done = emergency(
                &host.sides,
                &host.mutations,
                &host.identity,
                &rings,
                &host.audit,
                now,
                trace,
            )?;
            host_id = done.reset.host_id.hyphenated();
            reset = Some(reset_report(&done, &rings));
        } else if !host
            .identity
            .was_reset()
            .map_err(|error| Failure::unavailable(format!("reading the identity: {error}")))?
        {
            return Err(Failure::unavailable(
                "the Host identity is neither the one the receipt names nor one a reset made \
                 from it: nothing was changed",
            ));
        }
        spent.step = Step::IdentityReset;
        progressed(&host.mutations, held, &spent, restore::AUDIT_PROGRESSED)?;
    }
    // The marker last: it ends the run. Its record goes to the trail of the identity the run
    // opened.
    restore::record(
        &host.mutations,
        &VolumeRestore(held),
        &Marker {
            mode: Mode::Clone,
            at: now,
            generation: held.generation(),
            previous_boot_id: spent.previous_boot_id,
            plan_id: spent.plan_id,
            awaiting: Vec::new(),
            settled: Vec::new(),
            plans: Vec::new(),
            audit_plane: None,
        },
        Initiator::System(INITIATOR.to_owned()),
    )
    .map_err(|error| Failure::unavailable(format!("recording the restore: {error}")))?;
    Ok(Cloned {
        spent,
        host_id,
        reset,
        retired: None,
    })
}

/// Retires every status list of the Authority Plane the registry of `held` holds, in a `dr` restore
/// (`req1-iam-community.md` Restore and clone: a `dr` of the Authority Plane opens new status lists,
/// and no list entry is drawn twice). Answers how many: none on a Host that runs no Authority Plane,
/// or whose lists a run before this one retired.
fn retire_status_lists(held: &Volume, now: u64) -> Result<u64, Failure> {
    use permguard_authority_plane::tokens::TokenStore as _;
    use permguard_authority_plane::tokens::files::FileTokens;
    use permguard_host_core::storage::journal::Options;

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
    let dir =
        permguard_host_core::storage::Dir::open(&state).map_err(|error| unavailable(&error))?;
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

/// What a `dr` restore changed of what the Authority Plane publishes.
struct PublishedAnew {
    /// The kids revoked of `authority.tokens`, and of `authority.trust`.
    tokens: Vec<String>,
    trust: Vec<String>,
    /// The number each goes on above; none on a Host that runs no Authority Plane.
    above: Option<u64>,
}

/// Raises what the Authority Plane publishes to other Hosts above what they may hold, and retires
/// both key sets, in a `dr` restore (`req1-iam-community.md` Restore and clone). Every Host keeps the
/// epoch of each set and the revision of the Identity Sources, and refuses a lower one: the Host
/// lost may have raised each past the snapshot, by as much as nobody knows, so each goes on above
/// the instant of the restore in milliseconds, which numbers raised one at a time do not reach, or
/// above the snapshot's own where that is higher. `keep` writes that in the registry first, so a
/// run done again after a crash, or a start, never publishes below it.
///
/// A set goes up with a new key alone, the snapshot's revoked. A `tokens` key may have signed tokens
/// the restored Authority does not know, so can neither revoke nor refuse one by one (BUG-0400). A
/// `trust` key may have been rotated away for a reason, and nothing needs it: it signs the Identity
/// Sources alone, which the next start signs again, and a Host verified the document it holds when
/// it took it.
fn publish_anew(
    mutations: &dyn permguard_host::operations::mutation::Engine,
    rings: &[Arc<permguard_host::keys::ring::Ring>],
    time: &permguard_host::time::TimeGuard,
    keep: impl FnOnce(&permguard_host::spaces::Floors) -> Result<(), String>,
) -> Result<PublishedAnew, Failure> {
    use permguard_host_core::rings::{AUTHORITY_TOKENS, AUTHORITY_TRUST, of_kind};

    let instant = time.trusted_now().map_err(|anomaly| {
        Failure::unavailable(format!("the instant of the restore: {anomaly}"))
    })?;
    let above = u64::try_from(instant)
        .ok()
        .and_then(|seconds| seconds.checked_mul(1000))
        .ok_or_else(|| Failure::unavailable("the clock reads no instant a restore runs at"))?;
    let sets = [AUTHORITY_TOKENS, AUTHORITY_TRUST];
    let planes = super::offline_ops::plane_rules();
    keep(&permguard_host::spaces::Floors::all_at(
        sets.into_iter().chain(planes.documents()),
        above,
    ))
    .map_err(|error| Failure::unavailable(format!("raising what the Host publishes: {error}")))?;
    let revoke = |set: &str, reason: &str| {
        let Some(ring) = rings.iter().find(|ring| of_kind(ring.id(), set)) else {
            return Ok(None);
        };
        ring.raise_above(above);
        revoke_keys(mutations, ring, reason).map(Some)
    };
    let tokens = revoke(
        AUTHORITY_TOKENS,
        "a dr restore: the Host lost may have signed tokens after the snapshot",
    )?;
    let trust = revoke(
        AUTHORITY_TRUST,
        "a dr restore: the Host lost may have rotated the key away after the snapshot",
    )?;
    Ok(PublishedAnew {
        above: (tokens.is_some() || trust.is_some()).then_some(above),
        tokens: tokens.unwrap_or_default(),
        trust: trust.unwrap_or_default(),
    })
}

/// Revokes every published key of `ring`. The prepublished key goes too, which the Host lost may
/// have activated and signed with; the active one last, replaced by a key generated now. Answers the
/// kids revoked.
fn revoke_keys(
    mutations: &dyn permguard_host::operations::mutation::Engine,
    ring: &permguard_host::keys::ring::Ring,
    reason: &str,
) -> Result<Vec<String>, Failure> {
    use permguard_host::keys::record::State;
    use permguard_host::keys::ring::{AUDIT_REVOKED, DOMAIN, REVOKE_RUN};
    use permguard_host::operations::mutation::{Applied, Begin, Failure as Refused};

    let view = ring
        .view()
        .map_err(|error| Failure::unavailable(format!("reading `{}`: {error}", ring.id())))?;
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
                        .revoke(applying, &key.kid, reason, None, ring.epoch())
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

/// Rolls every producer run of the volume over (WP-7.7, owner decision of 2026-10-26): each ends
/// at its snapshot's last durable record and its successor opens under the boot id the restore's
/// identity open recorded. Every producer directory is read first: one of a stream this restore
/// does not know refuses it, nothing written.
fn roll_over_streams(
    held: &Volume,
    opened: &permguard_host::identity::Identity,
    rings: &[Arc<permguard_host::keys::ring::Ring>],
    time: &Arc<permguard_host::time::TimeGuard>,
) -> Result<StreamsReport, Failure> {
    use permguard_stream::engine::{STREAMS, Streams};

    // Each space's producer spools: `spaces/<plane_id>/streams/<type>/<version>/producer/`, and, for
    // a Plane that runs in none, `spaces/<nil>/streams/<plane>/<type>/<version>/producer/`.
    let spaces = held.root().join(permguard_host::spaces::DIRECTORY);
    let mut found = Vec::new();
    for space in subdirs(&spaces)? {
        let root = spaces.join(&space).join(STREAMS);
        if space == permguard_host_core::ids::PlaneId::HOST.to_string() {
            for plane in subdirs(&root)? {
                refuse_unknown_producers(&root.join(&plane), &plane)?;
            }
            continue;
        }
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
                let plane_id =
                    permguard_host_core::ids::PlaneId::parse(&space).ok_or_else(|| {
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
        .find(|ring| ring.id() == permguard_host_core::rings::HOST_OPERATIONS)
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

/// Refuses the producer runs below `streams`, those of the Plane `plane`, which runs in no space:
/// this command knows no Plane but Permguard's, each of which runs in one, and a run nobody rolls
/// over would go on where the coordinator may hold more than the snapshot did.
fn refuse_unknown_producers(streams: &Path, plane: &str) -> Result<(), Failure> {
    for stream_type in subdirs(streams)? {
        for version in subdirs(&streams.join(&stream_type))? {
            let producers = streams.join(&stream_type).join(&version).join("producer");
            if !subdirs(&producers)?.is_empty() {
                return Err(Failure::unavailable(format!(
                    "the volume holds producer runs of `{plane}/{stream_type}` version {version}, \
                     of the plane `{plane}`, which this restore cannot roll over: nothing was \
                     changed"
                )));
            }
        }
    }
    Ok(())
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

/// The Host's lease a restore plan takes and its run holds: a holder of the restore's own, never
/// an instance's, drawn at the plan and bound in it.
#[cfg(feature = "shared-backend")]
fn restore_holder() -> Result<String, Failure> {
    use ring::rand::SecureRandom as _;

    let mut drawn = [0_u8; 16];
    ring::rand::SystemRandom::new()
        .fill(&mut drawn)
        .map_err(|_| Failure::internal("the system's random source refused"))?;
    Ok(format!("restore/{}", hex(&drawn)))
}

/// What the plan of a restore of `postgresql-s3` stores for the run to read back:
/// `<mode>\n<deployment>\n<the fence's holder>\n<previous boot id>\n<the plan's boot id>`, the
/// last the start the plan's own open of the identity recorded, which the run finds when no
/// instance started since.
#[cfg(feature = "shared-backend")]
fn shared_target(
    mode: Mode,
    deployment: &str,
    holder: &str,
    previous_boot_id: &[u8; 16],
    planned_boot_id: &[u8; 16],
) -> String {
    format!(
        "{}\n{deployment}\n{holder}\n{}\n{}",
        mode.as_str(),
        hex(previous_boot_id),
        hex(planned_boot_id)
    )
}

/// The scan of the shared state before a restore writes (`req1-iam-community.md` Restore and
/// clone: the scan covers every space and its tenants): the registry, and every tenant a row of a
/// space's tenant data is keyed by. Any finding refuses the restore.
#[cfg(feature = "shared-backend")]
fn shared_scan(backend: &SharedBackend, trace: &Trace) -> Result<(), Failure> {
    let findings = permguard_host_postgres_s3::restore::layout_findings(&backend.connected)
        .map_err(|error| Failure::unavailable(format!("{error:#}")))?;
    if !findings.is_empty() {
        return Err(damaged("the shared state", "record", &findings));
    }
    trace.say("the registry and the tenants' rows scanned, no finding");
    Ok(())
}

/// The recovery key the configuration resolves, checked against the one the manifest of the
/// newest backup still prepared in the restored database binds (TS-5), as a volume's restore
/// checks its own: a database restored outside a barrier is crash-consistent, bound to no key.
#[cfg(feature = "shared-backend")]
fn shared_key_bound(backend: &SharedBackend, trace: &Trace) -> Result<(), Failure> {
    let snapshot = permguard_host_postgres_s3::backup::snapshot_manifest(&backend.connected)
        .map_err(|error| {
            Failure::unavailable(format!("reading the snapshot's manifest: {error}"))
        })?;
    if snapshot.is_none() {
        trace.say(
            "no prepared backup in the database: a crash-consistent snapshot, bound to no recovery key",
        );
    }
    key_bound(snapshot.as_ref(), &backend.config, trace)
}

/// The fence's refusal: the Host's lease held by another than this restore.
#[cfg(feature = "shared-backend")]
fn lease_held(backend: &SharedBackend) -> Failure {
    Failure::usage(format!(
        "the Host's lease on `{}` is held: an instance of the Host is running, or a restore was \
         planned under another fence that has not expired; stop every instance of the Host and \
         plan again once its lease is free",
        backend.shared.backend
    ))
}

/// `restore plan` on `postgresql-s3`: the Host's lease taken as the fence, refused while an
/// instance holds it; the snapshot's last start read; the shared state scanned; the Host opened
/// and its rings; the plan signed and recorded, binding the lease's generation and holder. The
/// lease stays the restore's until the run, or until the plan expires.
#[cfg(feature = "shared-backend")]
fn plan_shared(
    globals: &Globals,
    server_config: Option<&Path>,
    mode: Mode,
    reason: String,
    out: &Path,
    trace: &Trace,
) -> Result<(), Failure> {
    use permguard_host::operations::plan::LIFETIME;

    reason_checked(&reason)?;
    // First of all, so an `--out` already there takes no fence and records nothing.
    let reserved = NewFile::claim(out)?;
    // Before the fence: taking it raises the lease's generation, whatever the plan then meets.
    let backend = SharedBackend::connect_to_every_space(server_config, trace)?;
    no_clone_under_way(backend.shared.restore.as_ref())?;
    // The fence first: the identity's open below records a start.
    let holder = restore_holder()?;
    let fence =
        permguard_host_postgres_s3::restore::Fence::take(&backend.connected, &holder, LIFETIME)
            .map_err(|error| Failure::unavailable(format!("{error:#}")))?
            .ok_or_else(|| lease_held(&backend))?;
    let guard = fence.guard();
    let planned = planned_shared(
        globals, backend, &fence, &holder, mode, reason, out, reserved, trace,
    );
    drop(guard);
    if planned.is_err() {
        // No plan binds the fence: the next instance takes the lease at once.
        let _ = fence.release();
    }
    planned
}

#[cfg(feature = "shared-backend")]
#[allow(clippy::too_many_arguments)]
fn planned_shared(
    globals: &Globals,
    backend: SharedBackend,
    fence: &permguard_host_postgres_s3::restore::Fence,
    holder: &str,
    mode: Mode,
    reason: String,
    out: &Path,
    reserved: NewFile,
    trace: &Trace,
) -> Result<(), Failure> {
    use permguard_host::api::plans::{Issue, sign_plan};
    use permguard_host::operations::mutation::{Applied, Begin, Failure as Refused};
    use permguard_host::operations::plan::{PlanSigner, RESTORE};

    let now = permguard_core::time::unix_now();
    let marked =
        backend.shared.restore.load().map_err(|error| {
            Failure::unavailable(format!("reading the restore marker: {error}"))
        })?;
    not_restored(marked.as_ref(), fence.generation(), mode, "plan again")?;
    trace.say(format!(
        "the Host's lease held as the fence, generation {}",
        fence.generation()
    ));
    let previous = permguard_host_postgres_s3::restore::last_start(&backend.connected)
        .map_err(|error| Failure::unavailable(format!("{error:#}")))?
        .ok_or_else(|| {
            Failure::usage(format!(
                "the `{}` backend records no start: there is no Host to restore",
                backend.shared.backend
            ))
        })?;
    shared_scan(&backend, trace)?;
    shared_key_bound(&backend, trace)?;
    // The barrier the snapshot was taken in, held by no instance of the restored Host: lowered
    // before the plan is recorded, which it would refuse.
    permguard_host_postgres_s3::restore::lower_barrier(&backend.connected)
        .map_err(|error| Failure::unavailable(format!("{error:#}")))?;
    let deployment = hex(&backend.shared.home);
    let host = backend.open()?;
    let spaces = host.spaces()?.iter().map(named).collect();
    // Every ring through the configured custody, before anything is recorded.
    let rings = host.rings(false)?;
    let signer = rings
        .iter()
        .find(|ring| ring.id() == permguard_host_core::rings::HOST_OPERATIONS);
    let planner = planner();
    let previous_boot_id = hex(&previous.boot_id);
    let issued = sign_plan(
        signer.map(|ring| ring.as_ref() as &dyn PlanSigner),
        Issue {
            kind: RESTORE,
            internal: RESTORE,
            stored_target: shared_target(
                mode,
                &deployment,
                holder,
                &previous.boot_id,
                &host.identity.boot_id(),
            ),
            target: deployment.clone(),
            revision: fence.generation(),
            parameters: &[
                ("mode", mode.as_str()),
                ("previous_boot_id", previous_boot_id.as_str()),
                ("reason", reason.as_str()),
            ],
            principal: &planner,
        },
        host.identity.host_id(),
        false,
        now,
    )
    .map_err(|refusal| {
        Failure::unavailable(format!(
            "{}: start the server once, which activates the ring's first key and records it",
            refusal_text(&refusal)
        ))
    })?;
    reserved.fill(&issued.envelope)?;
    let target = Some(format!("restore-plan:{}", mode.as_str()));
    let recorded = host.mutations.run(
        Begin {
            domain: restore::DOMAIN,
            operation: restore::PLAN,
            action: restore::AUDIT_PLANNED,
            initiator: Initiator::System(INITIATOR.to_owned()),
            request: None,
            target: target.clone(),
        },
        |applying| {
            host.plans
                .plan(applying, issued.plan.clone())
                .map_err(|refusal| Refused::Refused(refusal_text(&refusal)))?;
            Ok(Applied {
                revision: fence.generation(),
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
        &super::shared::answered(
            RestorePlan {
                mode: mode.as_str().to_owned(),
                host_id: host.identity.host_id().hyphenated(),
                volume_id: None,
                deployment: Some(deployment),
                generation: fence.generation(),
                previous_boot_id,
                files_checked: None,
                spaces,
                reason,
                plan_id: issued.plan.plan_id.clone(),
                plan_digest: issued.plan_digest,
                expires: permguard_host::api::rfc3339(issued.expires),
            },
            Some(&host.config),
        ),
        globals.output,
        trace,
    )
}

/// `restore run` on `postgresql-s3`: the plan read back; the Host's lease taken again by the plan's
/// holder at the plan's generation, refused when any other held it since; no start since the plan;
/// the shared state scanned again; then the mode's transition, every write under the fence, the
/// marker last but the plan's consumption, and the lease released.
#[cfg(feature = "shared-backend")]
fn run_shared(
    globals: &Globals,
    server_config: Option<&Path>,
    mode: Mode,
    confirm_file: Option<&Path>,
    trace: &Trace,
) -> Result<(), Failure> {
    use permguard_host::operations::plan::{LIFETIME, RESTORE};

    let now = permguard_core::time::unix_now();
    // Before the fence, so the plan is unspent: the configuration may have changed since it.
    let backend = SharedBackend::connect_to_every_space(server_config, trace)?;
    let receipt = crate::confirm::read_bytes(
        confirm_file,
        "restore receipt",
        permguard_host::operations::plan::MAX_ENVELOPE_BYTES,
    )?;
    // A `clone` run a crash stopped once its receipt was spent: completed by this run, of the same
    // receipt, or nothing runs (D-1166). The Host's lease is taken again by the holder the plan
    // bound while the plans store keeps the plan, so the stopped run's holding goes on; once the
    // plan is forgotten, that holding has expired, and this run takes one of its own.
    if let Some(spent) =
        restore::under_way(backend.shared.restore.as_ref()).map_err(Failure::unavailable)?
    {
        resumable(&spent, mode, &receipt, spent.generation)?;
        let holder = match backend
            .shared
            .plans
            .find(&hex(&spent.plan_id))
            .map_err(|error| Failure::unavailable(format!("reading the plans: {error}")))?
        {
            Some((plan, _)) => plan
                .target
                .split('\n')
                .nth(2)
                .map(ToOwned::to_owned)
                .ok_or_else(|| Failure::usage("--confirm-file is not a restore's receipt"))?,
            None => restore_holder()?,
        };
        let fence =
            permguard_host_postgres_s3::restore::Fence::take(&backend.connected, &holder, LIFETIME)
                .map_err(|error| Failure::unavailable(format!("{error:#}")))?
                .ok_or_else(|| lease_held(&backend))?;
        let guard = fence.guard();
        let ran = resumable(&spent, mode, &receipt, fence.generation()).and_then(|()| {
            let resumed_after = spent.step.as_str().to_owned();
            let deployment = hex(&backend.shared.home);
            let config = backend.config.clone();
            let cloned = resume_shared_clone(backend, &fence, spent, now, trace)?;
            render(
                &super::shared::answered(
                    cloned.report(Some(deployment), fence.generation(), Some(resumed_after)),
                    Some(&config),
                ),
                globals.output,
                trace,
            )
        });
        drop(guard);
        let released = fence.release();
        ran?;
        return released.map_err(|error| Failure::unavailable(format!("{error:#}")));
    }
    // The plan as the plan step stored it, read before anything is opened: it names the fence.
    let host_id = permguard_host::identity::provisioned_in(
        backend.shared.identity.as_ref(),
        &backend.shared.home,
    )
    .map_err(|error| Failure::unavailable(format!("reading the identity: {error}")))?
    .map(|provisioned| provisioned.host_id)
    .ok_or_else(|| {
        Failure::usage("the backend holds no Host identity: there is no Host to restore")
    })?;
    let planner = planner();
    let plan = permguard_host::api::plans::held_plan(
        &permguard_host::api::Replay::new(std::sync::Arc::clone(&backend.shared.plans)),
        &planner,
        &receipt,
        host_id,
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
    let not_a_receipt = || Failure::usage("--confirm-file is not a restore's receipt");
    if plan.kind != RESTORE || plan.operation != RESTORE {
        return Err(not_a_receipt());
    }
    let mut bound = plan.target.split('\n');
    let (Some(planned), Some(deployment), Some(holder), Some(previous), Some(plan_boot), None) = (
        bound.next(),
        bound.next(),
        bound.next(),
        bound.next(),
        bound.next(),
        bound.next(),
    ) else {
        return Err(not_a_receipt());
    };
    let (Some(previous_boot_id), Some(plan_boot_id)) = (read_hex(previous), read_hex(plan_boot))
    else {
        return Err(not_a_receipt());
    };
    if planned != mode.as_str() {
        return Err(Failure::usage(format!(
            "the plan restores in `{planned}` mode, not `{}`",
            mode.as_str()
        )));
    }
    if deployment != hex(&backend.shared.home) {
        return Err(Failure::usage("the plan restores another deployment"));
    }
    // The fence the plan took, still the plan's holder's at the plan's generation: any other
    // holding since, an instance's, raised the generation or holds the lease now.
    let fence =
        permguard_host_postgres_s3::restore::Fence::take(&backend.connected, holder, LIFETIME)
            .map_err(|error| Failure::unavailable(format!("{error:#}")))?
            .ok_or_else(|| lease_held(&backend))?;
    if fence.generation() != plan.revision {
        let _ = fence.release();
        return Err(Failure::usage(format!(
            "the plan proved the fence under the lease generation {}, and the Host's lease was \
             held since, now at {}: stop every instance and plan again",
            plan.revision,
            fence.generation()
        )));
    }
    let guard = fence.guard();
    let ran = ran_shared(
        globals,
        backend,
        &fence,
        (&plan, &receipt),
        mode,
        (previous_boot_id, plan_boot_id),
        now,
        trace,
    );
    drop(guard);
    // The run's end, done or refused: the next start takes the lease at once. A crash keeps it
    // the restore's until it expires, so the run is done again under the same plan.
    let released = fence.release();
    ran?;
    released.map_err(|error| Failure::unavailable(format!("{error:#}")))
}

#[cfg(feature = "shared-backend")]
#[allow(clippy::too_many_arguments)]
fn ran_shared(
    globals: &Globals,
    backend: SharedBackend,
    fence: &permguard_host_postgres_s3::restore::Fence,
    (plan, receipt): (&permguard_host::api::replay::Plan, &[u8]),
    mode: Mode,
    (previous_boot_id, plan_boot_id): ([u8; 16], [u8; 16]),
    now: u64,
    trace: &Trace,
) -> Result<(), Failure> {
    let marked =
        backend.shared.restore.load().map_err(|error| {
            Failure::unavailable(format!("reading the restore marker: {error}"))
        })?;
    not_restored(marked.as_ref(), fence.generation(), mode, "plan again")?;
    // No instance started since the plan: its start would have recorded another boot.
    let found = permguard_host_postgres_s3::restore::last_start(&backend.connected)
        .map_err(|error| Failure::unavailable(format!("{error:#}")))?;
    if found.map(|boot| boot.boot_id) != Some(plan_boot_id) {
        return Err(Failure::usage(
            "an instance of the Host started, or an offline command opened it, since the plan: \
             stop every instance and plan again",
        ));
    }
    shared_scan(&backend, trace)?;
    // Again at the run: the configuration may have changed since the plan.
    shared_key_bound(&backend, trace)?;
    let deployment = hex(&backend.shared.home);
    let host = backend.open()?;
    // The run is not an incarnation: the plan's start stays the last, as a run again checks.
    host.put_back_start()?;
    // Every ring through the configured custody before anything changes.
    let rings = host.rings(true)?;
    let plan_id = read_hex(&plan.plan_id)
        .ok_or_else(|| Failure::internal("the plan's id is not 16 bytes"))?;
    // A `clone` spends its plan before anything changes, as on a volume (D-1166).
    if mode == Mode::Clone {
        let spent = Spent {
            plan_id,
            receipt: Spent::digest(receipt),
            generation: fence.generation(),
            host_id: host.identity.host_id(),
            previous_boot_id,
            step: Step::Spent,
            resumed: 0,
            at: now,
        };
        shared_progressed(&host, fence, &spent, restore::AUDIT_SPENT)?;
        permguard_host::api::plans::consume_plan(
            host.mutations.as_ref(),
            &host.plans,
            &planner(),
            plan,
        )
        .map_err(|error| Failure::unavailable(format!("consuming the plan: {error}")))?;
        let (spent, retired) = shared_retire_spent(&host, fence, spent, trace)?;
        let config = host.config.clone();
        drop((rings, host));
        let mut cloned = finish_shared_clone(config.clone(), fence, spent, false, now, trace)?;
        cloned.retired = Some(retired);
        return render(
            &super::shared::answered(
                cloned.report(Some(deployment), fence.generation(), None),
                Some(&config),
            ),
            globals.output,
            trace,
        );
    }
    let spaces = host.spaces()?;
    let awaiting = match mode {
        Mode::Dr => {
            let taken = permguard_host_postgres_s3::restore::security_seqs(&host.connected)
                .map_err(|error| Failure::unavailable(format!("{error:#}")))?;
            let shipped = permguard_host_postgres_s3::restore::shipped(&host.connected)
                .map_err(|error| format!("{error:#}"));
            restore::awaiting(
                &spaces,
                &super::offline_ops::plane_rules(),
                |space| taken.get(space).copied(),
                known_of(&host.audit, &shipped, trace),
                marked.as_ref(),
            )
        }
        Mode::Forensic | Mode::Clone => Vec::new(),
    };
    let awaiting_reconcile = (mode == Mode::Dr).then(|| left_awaiting(&awaiting, &spaces));
    let marker = Marker {
        mode,
        at: now,
        generation: fence.generation(),
        previous_boot_id,
        plan_id,
        awaiting,
        settled: Vec::new(),
        plans: Vec::new(),
        audit_plane: shipped_to(host.shared.platform.as_ref(), mode, trace),
    };
    let store = fence.marker();
    let record = || {
        restore::record(
            host.mutations.as_ref(),
            store.as_ref(),
            &marker,
            Initiator::System(INITIATOR.to_owned()),
        )
        .map_err(|error| Failure::unavailable(format!("recording the restore: {error}")))
    };
    let planner = planner();
    let consume = || {
        permguard_host::api::plans::consume_plan(
            host.mutations.as_ref(),
            &host.plans,
            &planner,
            plan,
        )
        .map_err(|error| Failure::unavailable(format!("consuming the plan: {error}")))
    };
    // What the Authority Plane publishes and the status lists before the marker, as on a volume; no
    // producer run to roll over, the shared backend keeping none (E6).
    let published = match mode {
        Mode::Dr => Some(publish_anew(
            host.mutations.as_ref(),
            &rings,
            &host.time,
            |floors| {
                let kept = fence.publish_above(floors);
                kept.map_err(|error| format!("{error:#}"))
            },
        )?),
        Mode::Forensic | Mode::Clone => None,
    };
    let status_lists_retired = match mode {
        Mode::Dr => Some(retire_shared_status_lists(&host, &spaces, now)?),
        Mode::Forensic | Mode::Clone => None,
    };
    record()?;
    consume()?;
    render(
        &super::shared::answered(
            RestoreReport {
                mode: mode.as_str().to_owned(),
                deployment: Some(deployment),
                host_id: host.identity.host_id().hyphenated(),
                generation: fence.generation(),
                previous_boot_id: hex(&previous_boot_id),
                plan_id: plan.plan_id.clone(),
                reset: None,
                streams: None,
                published_above: published.as_ref().and_then(|published| published.above),
                token_keys_revoked: published.as_ref().map(|published| published.tokens.clone()),
                trust_keys_revoked: published.map(|published| published.trust),
                status_lists_retired,
                awaiting_reconcile,
                spaces_retired: None,
                resumed_after: None,
            },
            Some(&host.config),
        ),
        globals.output,
        trace,
    )
}

/// Records `spent` in the shared state as the run's operation, audited `action`, under `fence`.
#[cfg(feature = "shared-backend")]
fn shared_progressed(
    host: &super::shared::OfflineHost,
    fence: &permguard_host_postgres_s3::restore::Fence,
    spent: &Spent,
    action: &'static str,
) -> Result<(), Failure> {
    restore::progress(
        host.mutations.as_ref(),
        fence.marker().as_ref(),
        spent,
        action,
        Initiator::System(INITIATOR.to_owned()),
    )
    .map_err(|error| Failure::unavailable(format!("recording the `clone` run: {error}")))
}

/// The first step of a `clone` run on `postgresql-s3` once its receipt is spent: every row keyed
/// by a copied space and its objects retired under `fence`, then the step recorded. Answers the
/// run advanced and the spaces the registry held.
#[cfg(feature = "shared-backend")]
fn shared_retire_spent(
    host: &super::shared::OfflineHost,
    fence: &permguard_host_postgres_s3::restore::Fence,
    mut spent: Spent,
    trace: &Trace,
) -> Result<(Spent, Vec<String>), Failure> {
    let spaces = host.spaces()?.iter().map(named).collect();
    let removed = fence
        .retire_copied_spaces(&host.connected)
        .map_err(|error| {
            Failure::unavailable(format!("retiring the snapshot's spaces: {error:#}"))
        })?;
    trace.say(format!("{removed} object(s) of the copied spaces removed"));
    spent.step = Step::SpacesRetired;
    shared_progressed(host, fence, &spent, restore::AUDIT_PROGRESSED)?;
    Ok((spent, spaces))
}

/// `restore run` of the receipt a stopped `clone` run spent on `postgresql-s3` (D-1166), under the
/// holding `fence` of this run: the steps after the one recorded, once each, recorded as a
/// resumption.
#[cfg(feature = "shared-backend")]
fn resume_shared_clone(
    backend: SharedBackend,
    fence: &permguard_host_postgres_s3::restore::Fence,
    mut spent: Spent,
    now: u64,
    trace: &Trace,
) -> Result<Cloned, Failure> {
    trace.say(format!(
        "resuming the `clone` run of plan {}, stopped after the step `{}`",
        hex(&spent.plan_id),
        spent.step.as_str()
    ));
    if spent.step != Step::Spent {
        let config = backend.config.clone();
        drop(backend);
        return finish_shared_clone(config, fence, spent, true, now, trace);
    }
    // Nothing but the plan changed: the Host opens as the snapshot held it.
    let host = backend.open()?;
    host.put_back_start()?;
    spent.resumed += 1;
    shared_progressed(&host, fence, &spent, restore::AUDIT_RESUMED)?;
    // The plan, spent before anything else unless the run stopped between the two.
    if let Some((plan, false)) = host
        .plans
        .find(&hex(&spent.plan_id))
        .map_err(|error| Failure::unavailable(format!("reading the plans: {error}")))?
    {
        permguard_host::api::plans::consume_plan(
            host.mutations.as_ref(),
            &host.plans,
            &planner(),
            &plan,
        )
        .map_err(|error| Failure::unavailable(format!("consuming the plan: {error}")))?;
    }
    let (spent, retired) = shared_retire_spent(&host, fence, spent, trace)?;
    let config = host.config.clone();
    drop(host);
    let mut cloned = finish_shared_clone(config, fence, spent, false, now, trace)?;
    cloned.retired = Some(retired);
    Ok(cloned)
}

/// The steps of a `clone` run on `postgresql-s3` once the snapshot's spaces are retired (D-1166),
/// the Host opened again as the retirement left it: the identity reset, completed when a crash
/// stopped it inside, then the marker. `resumption` records this run as one that resumed `spent`.
#[cfg(feature = "shared-backend")]
fn finish_shared_clone(
    config: permguard_core::Config,
    fence: &permguard_host_postgres_s3::restore::Fence,
    mut spent: Spent,
    resumption: bool,
    now: u64,
    trace: &Trace,
) -> Result<Cloned, Failure> {
    let backend = SharedBackend::of(config, trace)?;
    let mut reset = backend
        .complete_reset(now)?
        .map(|(resumed, rings)| resumed_report(resumed, &rings));
    if reset.is_some() {
        trace.say("the identity reset the run stopped inside was completed");
    }
    let host = backend.open()?;
    // The run is not an incarnation: the plan's start stays the last.
    host.put_back_start()?;
    let rings = host.rings(true)?;
    if resumption {
        spent.resumed += 1;
        shared_progressed(&host, fence, &spent, restore::AUDIT_RESUMED)?;
    }
    let mut host_id = host.identity.host_id().hyphenated();
    if spent.step < Step::IdentityReset {
        if host.identity.host_id() == spent.host_id {
            // The copied spaces are retired, and their memberships with them: none is left to
            // settle.
            let done = emergency(
                &permguard_host::membership::Sides::new(Vec::new()),
                host.mutations.as_ref(),
                &host.identity,
                &rings,
                &host.audit,
                now,
                trace,
            )?;
            host_id = done.reset.host_id.hyphenated();
            reset = Some(reset_report(&done, &rings));
        } else if !host
            .identity
            .was_reset()
            .map_err(|error| Failure::unavailable(format!("reading the identity: {error}")))?
        {
            return Err(Failure::unavailable(
                "the Host identity is neither the one the receipt names nor one a reset made \
                 from it: nothing was changed",
            ));
        }
        spent.step = Step::IdentityReset;
        shared_progressed(&host, fence, &spent, restore::AUDIT_PROGRESSED)?;
    }
    restore::record(
        host.mutations.as_ref(),
        fence.marker().as_ref(),
        &Marker {
            mode: Mode::Clone,
            at: now,
            generation: fence.generation(),
            previous_boot_id: spent.previous_boot_id,
            plan_id: spent.plan_id,
            awaiting: Vec::new(),
            settled: Vec::new(),
            plans: Vec::new(),
            audit_plane: None,
        },
        Initiator::System(INITIATOR.to_owned()),
    )
    .map_err(|error| Failure::unavailable(format!("recording the restore: {error}")))?;
    Ok(Cloned {
        spent,
        host_id,
        reset,
        retired: None,
    })
}

/// Retires every status list of each Authority Plane `spaces` holds, on `postgresql-s3`, in a
/// `dr` restore (D-512): its lists' rows go, and their tokens with them. Answers how many.
#[cfg(feature = "shared-backend")]
fn retire_shared_status_lists(
    host: &super::shared::OfflineHost,
    spaces: &permguard_host::spaces::Spaces,
    now: u64,
) -> Result<u64, Failure> {
    let authority: Vec<_> = spaces
        .iter()
        .filter(|space| space.kind() == permguard_core::identifier::Kind::AuthorityPlane)
        .collect();
    if authority.is_empty() {
        return Ok(0);
    }
    let stores = host
        .shared
        .handle::<permguard_authority_plane::plane::AuthorityStores>()
        .ok_or_else(|| Failure::internal("the shared backend keeps no Authority Plane's stores"))?;
    let mut retired = 0;
    for space in authority {
        let opened = (stores.space)(space.plane_id())
            .map_err(|error| Failure::unavailable(format!("the status lists: {error}")))?;
        retired += opened
            .tokens
            .retire_every_list(INITIATOR, now)
            .map_err(|error| Failure::unavailable(format!("the status lists: {error}")))?
            as u64;
    }
    Ok(retired)
}

/// What `restore reconcile` does of a space it cannot prove complete: `approve` a plan, or
/// `--accept-risk` with `--operator` (D-890).
fn reconcile_settling(
    config: &permguard_core::Config,
    approve: Option<crate::args::ReconcileAction>,
    accept_risk: Option<String>,
    operator: Option<String>,
) -> Result<Option<super::reconcile::Settling>, Failure> {
    match approve {
        Some(crate::args::ReconcileAction::Approve { plan, operator }) => {
            super::reconcile::approving(&plan, operator).map(Some)
        }
        None => super::reconcile::settling(config, accept_risk, operator),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// WP-7.9: a boot id reads back from the hex the plan stores, and nothing else does.
    #[test]
    fn a_boot_id_reads_back_from_its_hex_only() {
        let id = [0xab_u8, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 0xff];
        assert_eq!(read_hex(&hex(&id)), Some(id));
        assert_eq!(read_hex(&hex(&id)[..30]), None);
        assert_eq!(read_hex(&format!("{}0", hex(&id))), None);
        assert_eq!(read_hex(&"g".repeat(32)), None);
        assert_eq!(read_hex(&"+1".repeat(16)), None);
    }
}
