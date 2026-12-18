// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The migrations of a volume's subsystem layouts, run offline under the volume's lock: the same
//! code the server binary's `migrate` command and the command line's run.

use std::io::Write;
use std::path::PathBuf;

use anyhow::{Context, Result};

/// What can be asked of the subsystem layouts from the command line (WP-1.9). Every command runs
/// offline: it takes the volume's lock, so it fails while a server holds the volume, and the
/// server refuses to start while a migration is between two sides.
///
/// The commands are plain values: the `cli` feature makes them a `clap` subcommand, for a binary
/// that parses them, and a build that only runs them links no argument parser.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "cli", derive(clap::Subcommand))]
pub enum MigrateCommand {
    /// List every subsystem laid out on the volume: its version, generation and where its
    /// migration stands.
    Status {
        /// The volume's root, the server's working directory.
        #[cfg_attr(feature = "cli", arg(long, value_name = "DIRECTORY"))]
        volume: PathBuf,
    },
    /// Land a migration a crash interrupted: before the switch the new generation is abandoned,
    /// after it the commit is written, a finalize or a rollback in progress is completed.
    Recover {
        /// The volume's root, the server's working directory.
        #[cfg_attr(feature = "cli", arg(long, value_name = "DIRECTORY"))]
        volume: PathBuf,

        /// The subsystem.
        #[cfg_attr(feature = "cli", arg(long, value_name = "NAME"))]
        subsystem: String,
    },
    /// Return a committed migration to its old generation, when the new one is as the commit
    /// left it; a generation the server has since written into is never discarded.
    Rollback {
        /// The volume's root, the server's working directory.
        #[cfg_attr(feature = "cli", arg(long, value_name = "DIRECTORY"))]
        volume: PathBuf,

        /// The subsystem.
        #[cfg_attr(feature = "cli", arg(long, value_name = "NAME"))]
        subsystem: String,
    },
    /// Remove the old generation of a committed migration: the rollback horizon ends here, and
    /// only here.
    Finalize {
        /// The volume's root, the server's working directory.
        #[cfg_attr(feature = "cli", arg(long, value_name = "DIRECTORY"))]
        volume: PathBuf,

        /// The subsystem.
        #[cfg_attr(feature = "cli", arg(long, value_name = "NAME"))]
        subsystem: String,
    },
}

/// Runs one offline `migrate` command, holding the volume it names (WP-1.9).
pub fn migrate(what: &MigrateCommand, out: &mut dyn Write) -> Result<()> {
    use permguard_host::storage::volume::hold;

    let volume_root = match what {
        MigrateCommand::Status { volume }
        | MigrateCommand::Recover { volume, .. }
        | MigrateCommand::Rollback { volume, .. }
        | MigrateCommand::Finalize { volume, .. } => volume,
    };
    let volume = hold(volume_root)
        .with_context(|| format!("holding the volume at {}", volume_root.display()))?;
    migrate_on(&volume, what, out)
}

/// [`migrate`] on `volume`, held by the caller: the command line runs the migration a plan names
/// under the lock it verified and spent the plan under, so no new claim slips between the two
/// (TC-3). The volume a command names is the one held.
pub fn migrate_on(
    volume: &permguard_host::storage::volume::Volume,
    what: &MigrateCommand,
    out: &mut dyn Write,
) -> Result<()> {
    use permguard_host::storage::migrate::{self, Layout};

    let now = permguard_core::time::unix_now();
    let volume_root = volume.root();
    let subsystem = match what {
        MigrateCommand::Status { .. } => None,
        MigrateCommand::Recover { subsystem, .. }
        | MigrateCommand::Rollback { subsystem, .. }
        | MigrateCommand::Finalize { subsystem, .. } => Some(subsystem.as_str()),
    };
    match (what, subsystem) {
        (MigrateCommand::Status { .. }, _) => {
            let all = migrate::status(volume).context("reading the layouts")?;
            if all.is_empty() {
                writeln!(out, "no subsystem is laid out on {}", volume_root.display())
                    .context("writing the result")?;
            }
            for status in all {
                let previous = status
                    .manifest
                    .previous
                    .as_ref()
                    .map(|p| format!(", previous version {} in {}", p.version, p.directory))
                    .unwrap_or_default();
                let kept = status
                    .commit
                    .as_ref()
                    .map(|commit| {
                        format!(
                            ", old generation kept for {}s",
                            now.saturating_sub(commit.committed_at)
                        )
                    })
                    .unwrap_or_default();
                writeln!(
                    out,
                    "{}: version {} generation {} in {} ({}{previous}{kept})",
                    status.manifest.subsystem,
                    status.manifest.active.version,
                    status.manifest.active.generation,
                    status.manifest.active.directory,
                    status.phase.as_str()
                )
                .context("writing the result")?;
            }
        }
        (MigrateCommand::Recover { .. }, Some(subsystem)) => {
            let layout = Layout::open(volume, subsystem)
                .with_context(|| format!("opening the layout of {subsystem}"))?;
            let found = layout
                .recover(now)
                .with_context(|| format!("recovering the migration of {subsystem}"))?;
            writeln!(
                out,
                "{subsystem}: found {}, now {}",
                found.as_str(),
                layout
                    .status()?
                    .map_or("not laid out", |status| status.phase.as_str())
            )
            .context("writing the result")?;
        }
        (MigrateCommand::Rollback { .. }, Some(subsystem)) => {
            Layout::open(volume, subsystem)
                .with_context(|| format!("opening the layout of {subsystem}"))?
                .rollback(now)
                .with_context(|| format!("rolling back the migration of {subsystem}"))?;
            writeln!(out, "{subsystem}: rolled back to the previous generation")
                .context("writing the result")?;
        }
        (MigrateCommand::Finalize { .. }, Some(subsystem)) => {
            Layout::open(volume, subsystem)
                .with_context(|| format!("opening the layout of {subsystem}"))?
                .finalize(now)
                .with_context(|| format!("finalizing the migration of {subsystem}"))?;
            writeln!(out, "{subsystem}: finalized; the old generation is removed")
                .context("writing the result")?;
        }
        _ => unreachable!("every command names its subsystem or needs none"),
    }
    Ok(())
}
