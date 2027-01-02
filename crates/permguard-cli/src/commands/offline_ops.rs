// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! `permguard backup verify`, `permguard migrate import` (TC-3) and `permguard database`: a snapshot
//! checked against its signed manifest, a stopped server's volume moved into the `postgresql-s3`
//! backend, and that backend's tables brought to this build's versions, offline.
//!
//! | Command            | Does                                                                 |
//! | ------------------ | -------------------------------------------------------------------- |
//! | `backup verify`    | the snapshot's files against the manifest, under the exported bundle |
//! | `migrate import`   | the volume into the `postgresql-s3` backend, store by store          |
//! | `database status`  | each owner's tables against this build's versions                    |
//! | `database plan`    | the statements a run would execute, changing nothing                 |
//! | `database migrate` | each owner's tables brought to this build's versions, the Host first |
//!
//! Nothing converts a volume's layout: this release is a first setup and reads nothing of before
//! (`req1-iam-community.md` A structural change, S-001).

use permguard_core::encoding::hex;
use std::path::Path;
use std::process::ExitCode;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::Serialize;

#[cfg(feature = "authority-plane")]
use permguard_core::identifier::Kind;
use permguard_host::operations::backup::{self, Consistency};
use permguard_host::spaces::rules::PlaneRules;

use super::host::{rooted_file, volume_of};
use super::host_ops::BundleFile;
use crate::args::{BackupVerifyAction, DatabaseAction, Globals, MigrateAction};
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
    /// What was replaced with a later value: the clock's high-water mark (BUG-0206), and what the
    /// Host keeps of its members at work, new ones too.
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

/// What each Plane declares of its space for a backup and a restore, from the Plane's own crate:
/// a space of a Plane this build does not link is held to the strict reading.
pub(crate) fn plane_rules() -> PlaneRules {
    let rules = PlaneRules::default();
    #[cfg(feature = "authority-plane")]
    let rules = rules.with(
        Kind::AuthorityPlane,
        permguard_authority_plane::plane::STORAGE,
    );
    #[cfg(feature = "volume-restore")]
    let rules = rules
        .with(
            Kind::ControlPlane,
            permguard_control_plane::handles::STORAGE,
        )
        .with(Kind::DataPlane, permguard_data_plane::handles::STORAGE);
    rules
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
    let config = shared
        .then(|| super::shared::shared_config(server_config, super::host::ON_A_VOLUME))
        .transpose()?;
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
    let verified = if let Some(config) = &config {
        super::shared::backup_verified(config, &manifest, &bundle_manifest, &items, &pin)?
    } else {
        backup::verify(
            &volume_of(globals)?,
            &plane_rules(),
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
        host_id: verdict.manifest.host_id.hex(),
        at: permguard_core::time::to_rfc3339(
            i64::try_from(verdict.manifest.at).unwrap_or(i64::MAX),
        ),
        differences,
        grown: verdict.grown,
        started: verdict.started,
        refreshed: verdict.refreshed,
    };
    let answered = super::shared::answered(report, config.as_ref());
    render(&answered, globals.output, trace)?;
    if answered.report().differences.is_empty() {
        Ok(ExitCode::SUCCESS)
    } else {
        Err(Failure::not_passed(
            "the snapshot differs from its manifest: it is only crash-consistent and must pass \
             normal recovery",
            permguard_core::codes::client::BACKUP_UNVERIFIED,
        ))
    }
}

/// Runs `permguard migrate import`: the stopped volume into the `postgresql-s3` backend its
/// configuration names.
pub fn migrate_command(
    globals: &Globals,
    server_config: Option<&Path>,
    action: MigrateAction,
    trace: &Trace,
) -> Result<ExitCode, Failure> {
    let MigrateAction::Import = action;
    let imported = super::shared::import(&volume_of(globals)?, server_config, trace)?;
    render(&imported, globals.output, trace)?;
    Ok(ExitCode::SUCCESS)
}

/// Runs `permguard database status`, `plan` or `migrate` on the `postgresql-s3` backend the
/// server's configuration names: `status` exits 2 when an owner's tables are not this build's.
pub fn database_command(
    globals: &Globals,
    server_config: Option<&Path>,
    action: DatabaseAction,
    trace: &Trace,
) -> Result<ExitCode, Failure> {
    let report = super::shared::database(server_config, action, trace)?;
    render(&report, globals.output, trace)?;
    Ok(if report.report().current() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(crate::failure::EXIT_NOT_READY)
    })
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

/// The configuration a restore reads, refused when it requires dual control: an offline plan
/// then needs an approval, which an offline command cannot collect.
#[cfg(feature = "volume-restore")]
pub(super) fn offline_config(
    server_config: Option<&Path>,
) -> Result<permguard_core::Config, Failure> {
    let config = server_config_of(server_config)?;
    if config
        .assurance()
        .requires(permguard_core::assurance::Control::OperationsDualControl)
    {
        return Err(Failure::usage(
            "the assurance profile requires dual control, under which an offline restore needs \
             an approval that no offline volume can collect yet: nothing was planned",
        ));
    }
    Ok(config)
}

/// Who plans an offline operation: the initiator every offline command acts as.
#[cfg(feature = "volume-restore")]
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
}
