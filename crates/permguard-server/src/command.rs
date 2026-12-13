// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The command set every Permguard build understands.
//!
//! Serving is what the binary does. It is not a command you name, it is what happens when you do not
//! name one: `permguard <config file>` starts the server, and a named command is how you ask for
//! something else instead.
//!
//! [`Command`] is a plain `clap` subcommand enum, so a build that adds commands of its own flattens
//! it into a larger enum and hands the shared variants back to [`App::dispatch`](crate::App::dispatch)
//! through [`Action`]:
//!
//! ```ignore
//! #[derive(Subcommand)]
//! enum MyCommand {
//!     #[command(flatten)]
//!     Shared(permguard_server::Command),
//!     License(LicenseArgs),
//! }
//! ```
//!
//! Neither the executable name nor the description lives here: [`App`](crate::App) stamps those onto
//! the parser from the product identity the binary supplied.

use std::path::{Path, PathBuf};

use clap::{Args, Parser, Subcommand};

use clap::builder::TypedValueParser as _;
use permguard_core::config::{
    SETTING_ADMIN_ADDR, SETTING_LOG_FORMAT, SETTING_LOG_LEVEL, SETTING_PUBLIC_GRPC_ADDR,
    SETTING_PUBLIC_HTTP_ADDR, SETTING_TELEMETRY_ADDR,
};
use permguard_core::{LogFormat, LogLevel};

/// The spellings `--log-level` accepts, and which of them the help lists.
///
/// `LogLevel::ALL` is the canonical set and is what a reader is shown; `from_str` also takes
/// `warning`, which stays accepted and stays out of the listing — an alias in a `[possible values:]`
/// reads as a sixth level rather than a second name for one. A test below asserts that every
/// spelling here parses and that no canonical one is missing, so the two cannot drift.
const LOG_LEVEL_ALIASES: &[&str] = &["warning"];

/// The same, for `--log-format`: `text` and `pretty` are `terminal`.
const LOG_FORMAT_ALIASES: &[&str] = &["text", "pretty"];

/// Declares the accepted values so that `--help` lists them the way every other enumerated flag in
/// this product lists them — `[possible values: …]`, not a sentence in the description that no
/// completion script and no `-o json` consumer can read.
fn spellings(
    canonical: &[&'static str],
    aliases: &[&'static str],
) -> Vec<clap::builder::PossibleValue> {
    canonical
        .iter()
        .map(|name| clap::builder::PossibleValue::new(*name))
        .chain(
            aliases
                .iter()
                .map(|name| clap::builder::PossibleValue::new(*name).hide(true)),
        )
        .collect()
}

/// Reads a log level, reporting an unknown name as `clap` reports any other bad value.
fn parse_log_level(value: &str) -> Result<LogLevel, String> {
    value
        .parse()
        .map_err(|error: anyhow::Error| error.to_string())
}

/// Reads a log format, reporting an unknown name as `clap` reports any other bad value.
fn parse_log_format(value: &str) -> Result<LogFormat, String> {
    value
        .parse()
        .map_err(|error: anyhow::Error| error.to_string())
}

/// The argument parser for a build that adds no command of its own.
///
/// `args_conflicts_with_subcommands` keeps the two forms from being mixed, and
/// `subcommand_negates_reqs` is what lets the configuration file stay a required argument of the
/// default action while a named command needs none.
///
/// `long_about = None` keeps this explanation in the API docs and out of `--help`, where the text
/// belongs to the product identity the binary supplied.
#[derive(Parser, Debug)]
#[command(
    args_conflicts_with_subcommands = true,
    subcommand_negates_reqs = true,
    arg_required_else_help = true,
    long_about = None
)]
pub struct Cli {
    /// Arguments of the default action, absent when a command is named instead.
    ///
    /// The group is optional because `clap` builds it from the parsed arguments, and a named command
    /// supplies none of them: leaving it required would reintroduce the requirement that
    /// `subcommand_negates_reqs` just removed.
    #[command(flatten)]
    pub serve: Option<ServeArgs>,

    /// The named command, when the invocation asks for one instead of serving.
    #[command(subcommand)]
    pub command: Option<Command>,
}

/// The commands that ask for something other than serving.
#[derive(Subcommand, Debug, Clone, PartialEq, Eq)]
pub enum Command {
    /// Report the product version.
    Version,
    /// Work with the audit trail.
    Audit {
        /// What to do with it.
        #[command(subcommand)]
        what: AuditCommand,
    },
    /// Work with the Host's streams offline.
    Streams {
        /// What to do with them.
        #[command(subcommand)]
        what: StreamsCommand,
    },
    /// Work with a key ring.
    Keys {
        /// What to do with it.
        #[command(subcommand)]
        what: KeysCommand,
    },
    /// Work with the volume's ownership.
    Volume {
        /// What to do with it.
        #[command(subcommand)]
        what: VolumeCommand,
    },
    /// Work with the layout migrations of the volume's subsystems.
    Migrate {
        /// What to do with them.
        #[command(subcommand)]
        what: MigrateCommand,
    },
    /// Ask the server in this container to drain: what a `preStop` hook runs, so the drain
    /// starts inside the one grace budget (TD-1).
    Drain {
        /// The server's process id: the container's first process unless said otherwise.
        #[arg(long, default_value_t = 1)]
        pid: u32,
        /// How long to wait for it to stop, in seconds; 0, the default, asks and returns, which is
        /// what a hook inside the server's own container needs.
        #[arg(
            long,
            value_name = "SECONDS",
            default_value_t = 0,
            value_parser = clap::value_parser!(u64).range(0..=86_400)
        )]
        wait: u64,
    },
}

pub use permguard_offline::MigrateCommand;

/// What can be asked of a volume's ownership from the command line.
#[derive(Subcommand, Debug, Clone, PartialEq, Eq)]
pub enum VolumeCommand {
    /// Record the lease generation of the volume's new owner.
    ///
    /// Run by the orchestrator (an init container) or the recovery operator when the volume is
    /// handed to a new owner, before that owner starts. It takes the volume's lock, so it fails
    /// while a server holds the volume, and refuses a generation that does not increase. Every
    /// journal frame the next server writes carries the generation, so a frame from a writer whose
    /// claim was superseded is recognised on recovery. The claim is a fencing token in the data,
    /// not the fence: the previous writer must already be unable to write.
    Claim {
        /// The volume's root, the server's working directory.
        #[arg(long, value_name = "DIRECTORY")]
        volume: PathBuf,

        /// The new lease generation; higher than the current one.
        #[arg(
            long,
            value_name = "N",
            required_unless_present = "next",
            conflicts_with = "next"
        )]
        generation: Option<u64>,

        /// Move the claim one generation forward instead: what an orchestrator runs before every
        /// start of the process that owns the volume (TD-1).
        #[arg(long)]
        next: bool,

        /// With `--next`, create the volume directory when it is missing and its parent exists:
        /// the directory inside a mount, which the server can own and keep private.
        #[arg(long, conflicts_with = "generation")]
        create: bool,
    },
    /// Check everything on the volume that startup does not read, and repair nothing.
    ///
    /// Every journal of the storage library, frame by frame, and every content-addressed tree the
    /// planes keep, object by object. Run offline: it takes the volume's lock, so it fails while a
    /// server holds the volume. Exits non-zero when anything is found, and leaves every file as it
    /// was, for the operator to decide what to restore.
    Verify {
        /// The volume's root, the server's working directory.
        #[arg(long, value_name = "DIRECTORY")]
        volume: PathBuf,

        /// Check this many files in a thousand rather than all of them.
        #[arg(long, value_name = "PER_MILLE", value_parser = clap::value_parser!(u16).range(1..=1000))]
        sample: Option<u16>,
    },
}

/// What can be asked of a key ring from the command line.
#[derive(Subcommand, Debug, Clone, PartialEq, Eq)]
pub enum KeysCommand {
    /// Print a ring's public keys as a JWKS document.
    ///
    /// The *offline* way to obtain the public half of an operations ring — the keys that seal a
    /// trail. The running server also publishes them at `/server-host/v1/keys` on the Host port, or
    /// at `/host/v1/keys/host.operations` on a Host listener that serves plain TLS, and
    /// the two answer different needs: the endpoint serves the routine case — a dashboard, a
    /// rotation check — while this command reads the ring on disk, so it works with the server
    /// stopped, which is exactly when a restore needs it. Export from the volume before backing it
    /// up, keep the file off the host, and check restored seals against it: a forensic
    /// verification takes its keys from a snapshot made *before* the incident, never from the
    /// machine under suspicion, whose endpoint the same attacker could be answering.
    Export {
        /// The ring's directory on a stopped volume, `<volume>/host/keys/<ring>`.
        #[arg(long, value_name = "DIRECTORY")]
        directory: PathBuf,
    },
}

/// What can be asked of an audit trail from the command line.
#[derive(Subcommand, Debug, Clone, PartialEq, Eq)]
pub enum AuditCommand {
    /// Check that nothing in a trail has been altered.
    ///
    /// Named here and implemented by the binary, like every other collaborator: this crate knows
    /// that a trail can be verified, and the composition root knows what a trail is.
    Verify {
        /// The Host's volume, or its `host/audit/trails` directory.
        #[arg(long, value_name = "DIRECTORY")]
        directory: PathBuf,

        /// The `host.operations` public keys kept apart from the volume, as `keys export` prints
        /// them or as a JWKS document, to check the checkpoints' signatures against.
        ///
        /// Without it the keys the volume publishes are used and the report says it is not
        /// independent: verifying a checkpoint against keys taken from the machine under
        /// suspicion checks a signature against a key the same attacker could have replaced.
        #[arg(long, value_name = "JWKS")]
        keys: Option<PathBuf>,

        /// A checkpoint envelope kept outside the volume (`checkpoints/<name>.cose` as it was
        /// copied): the trail it names is verified from it to the newest record, so a history
        /// rewritten since is found whatever the volume holds now.
        #[arg(long, value_name = "COSE")]
        checkpoint: Option<PathBuf>,
    },
}

/// What can be asked of a stream's directory from the command line (WP-5.7c).
#[derive(Subcommand, Debug, Clone, PartialEq, Eq)]
pub enum StreamsCommand {
    /// Check that nothing in a stream's directory has been altered, offline.
    ///
    /// The directory is a producer's `<resource>/<host>` or a consumer's run, copied off the
    /// volume: every batch file's signature, envelope and Merkle root, each run's chain from
    /// genesis or from its anchor, the anchor's checkpoint, and every record the journal holds
    /// against the batch that signed it. Nothing is repaired. Exits `0` when every check holds,
    /// `2` when one found an alteration, `1` when the directory or the keys cannot be read.
    ///
    /// A producer's run is also checked against its successor's statement: its journal ends where
    /// the statement says, and its batches reach the sealed watermark it names, so an ended run's
    /// batches removed are found even while no later run has sealed one.
    ///
    /// What a copy alone cannot show: a tail deleted together with the STATE that names it, an
    /// older consistent copy put back whole, or whether a head below the first batch was ever
    /// anchored. Those need a commitment held elsewhere: what a consumer acknowledged, the audit
    /// trail's `host.stream.pruned` records.
    Verify {
        /// The stream's directory.
        #[arg(value_name = "DIRECTORY")]
        directory: PathBuf,

        /// The public keys of the ring the batches are signed under (`data.attest`), as
        /// `keys export` prints them or as a JWKS document, kept apart from the volume.
        #[arg(long, value_name = "JWKS")]
        keys: PathBuf,

        /// The producer's `host.operations` public keys, as `keys export` prints them or as a
        /// JWKS document, kept apart from the volume: each run statement is verified under them.
        ///
        /// A successor's statement says where its predecessor ended and how far it was sealed.
        /// Without these keys the statements are read as the journal holds them, and the report
        /// says so: a holder of the volume can rewrite a statement it cannot sign again.
        #[arg(long, value_name = "JWKS")]
        run_keys: Option<PathBuf>,
    },
}

/// A check that ran to its end and found what it was looking for not to hold: exit `2`, the
/// command line's status for every completed negative check.
#[derive(Debug)]
pub struct NegativeCheck(pub String);

impl std::fmt::Display for NegativeCheck {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for NegativeCheck {}

/// What an invocation resolved to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// Start the server: the default when no command is named.
    Serve(ServeArgs),
    /// Run the named command.
    Named(Command),
}

/// Arguments of the default action.
///
/// The configuration file is a required positional argument, and exactly one is accepted.
#[derive(Args, Debug, Clone, PartialEq, Eq)]
pub struct ServeArgs {
    /// Path to the configuration file.
    #[arg(value_name = "CONFIG_FILE")]
    config_file: PathBuf,

    /// Override the process's public HTTP listen address (`public.http`). Used by a composition
    /// that serves a plane on it; a server whose planes listen at their own addresses refuses it.
    #[arg(long, value_name = "ADDR")]
    public_http_addr: Option<String>,

    /// Override the process's public gRPC listen address (`public.grpc`). Used by a composition
    /// that serves a plane on it; a server whose planes listen at their own addresses refuses it.
    #[arg(long, value_name = "ADDR")]
    public_grpc_addr: Option<String>,

    /// Override the telemetry listen address from the configuration file.
    #[arg(long, value_name = "ADDR")]
    telemetry_addr: Option<String>,

    /// Override the admin listen address from the configuration file.
    #[arg(long, value_name = "ADDR")]
    admin_addr: Option<String>,

    /// Override how much the server says.
    #[arg(
        long,
        value_name = "LEVEL",
        // The listed spellings are exactly the ones `parse_log_level` takes, so `try_map`
        // never actually refuses — and if somebody adds one to only half of that, it
        // refuses rather than guessing.
        value_parser = clap::builder::PossibleValuesParser::new(spellings(
            &LogLevel::ALL.map(|level| level.as_str()),
            LOG_LEVEL_ALIASES,
        )).try_map(|value| parse_log_level(&value)),
    )]
    log_level: Option<LogLevel>,

    /// Override the shape records are written in.
    #[arg(
        long,
        value_name = "FORMAT",
        value_parser = clap::builder::PossibleValuesParser::new(spellings(
            &LogFormat::ALL.map(|format| format.as_str()),
            LOG_FORMAT_ALIASES,
        )).try_map(|value| parse_log_format(&value)),
    )]
    log_format: Option<LogFormat>,
}

impl Cli {
    /// Resolves the invocation to what it actually asked for.
    ///
    /// Returns `None` for an invocation that names neither a command nor a configuration file.
    /// `arg_required_else_help` turns that into help before parsing ever completes, so it is the
    /// caller's business only because a total function beats a panic on user input.
    pub fn action(self) -> Option<Action> {
        match (self.command, self.serve) {
            (Some(command), _) => Some(Action::Named(command)),
            (None, Some(args)) => Some(Action::Serve(args)),
            (None, None) => None,
        }
    }
}

impl Action {
    /// The command-line override layer this action contributes.
    pub fn setting_inputs(&self) -> Vec<(String, String)> {
        match self {
            Self::Serve(args) => args.setting_inputs(),
            Self::Named(_) => Vec::new(),
        }
    }
}

impl ServeArgs {
    /// Returns the configuration file this invocation named.
    pub fn config_file(&self) -> &Path {
        &self.config_file
    }

    /// The command-line overrides that feed the config, as the last precedence layer.
    ///
    /// Only flags the invocation actually passed appear here, so an absent flag never overwrites a
    /// value the configuration file supplied.
    pub fn setting_inputs(&self) -> Vec<(String, String)> {
        let addresses = [
            (SETTING_PUBLIC_HTTP_ADDR, self.public_http_addr.as_ref()),
            (SETTING_PUBLIC_GRPC_ADDR, self.public_grpc_addr.as_ref()),
            (SETTING_TELEMETRY_ADDR, self.telemetry_addr.as_ref()),
            (SETTING_ADMIN_ADDR, self.admin_addr.as_ref()),
        ];

        let logging = [
            (
                SETTING_LOG_LEVEL,
                self.log_level.map(|level| level.as_str().to_owned()),
            ),
            (
                SETTING_LOG_FORMAT,
                self.log_format.map(|format| format.as_str().to_owned()),
            ),
        ];

        addresses
            .into_iter()
            .filter_map(|(key, value)| value.map(|value| (key.to_owned(), value.clone())))
            .chain(
                logging
                    .into_iter()
                    .filter_map(|(key, value)| value.map(|value| (key.to_owned(), value))),
            )
            .collect()
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;

    /// Every spelling the help offers is a spelling the parser takes, and every canonical one is
    /// offered.
    ///
    /// The two live apart on purpose — the parser is `permguard-core`'s, which may not depend on
    /// `clap`, and the listing is this crate's — so this is what keeps them one contract. Add a
    /// level to the enum, or an alias to `from_str`, and this fails until the listing follows.
    #[test]
    fn every_listed_spelling_parses_and_every_level_is_listed() {
        let levels = spellings(
            &LogLevel::ALL.map(|level| level.as_str()),
            LOG_LEVEL_ALIASES,
        );
        for value in &levels {
            let name = value.get_name();
            assert!(
                parse_log_level(name).is_ok(),
                "`{name}` is offered and not accepted"
            );
        }
        for level in LogLevel::ALL {
            assert!(
                levels
                    .iter()
                    .any(|value| value.get_name() == level.as_str() && !value.is_hide_set()),
                "`{}` is a level and is not listed",
                level.as_str()
            );
        }

        let formats = spellings(
            &LogFormat::ALL.map(|format| format.as_str()),
            LOG_FORMAT_ALIASES,
        );
        for value in &formats {
            let name = value.get_name();
            assert!(
                parse_log_format(name).is_ok(),
                "`{name}` is offered and not accepted"
            );
        }
        for format in LogFormat::ALL {
            assert!(
                formats
                    .iter()
                    .any(|value| value.get_name() == format.as_str() && !value.is_hide_set()),
                "`{}` is a format and is not listed",
                format.as_str()
            );
        }
    }

    /// An alias is accepted and not advertised: a `[possible values:]` that listed `warning` beside
    /// `warn` would read as a sixth level rather than a second name for one.
    #[test]
    fn an_alias_is_accepted_and_stays_out_of_the_listing() {
        let levels = spellings(
            &LogLevel::ALL.map(|level| level.as_str()),
            LOG_LEVEL_ALIASES,
        );

        for alias in LOG_LEVEL_ALIASES {
            let listed = levels
                .iter()
                .find(|value| &value.get_name() == alias)
                .unwrap_or_else(|| panic!("`{alias}` is not offered at all"));

            assert!(listed.is_hide_set(), "`{alias}` is advertised as a level");
            assert!(parse_log_level(alias).is_ok(), "`{alias}` is not accepted");
        }
    }

    #[test]
    fn the_command_line_names_the_event_archive() {
        let parsed = Cli::try_parse_from([
            "permguard",
            "migrate",
            "events",
            "--volume",
            "/volume",
            "--backup",
            "snapshot-1",
            "--config",
            "/etc/permguard/server.yml",
        ])
        .expect("parsed");
        assert_eq!(
            parsed.command,
            Some(Command::Migrate {
                what: MigrateCommand::Events {
                    volume: PathBuf::from("/volume"),
                    backup: "snapshot-1".to_owned(),
                    config: PathBuf::from("/etc/permguard/server.yml"),
                },
            })
        );
        // The configuration is required: the history is measured against it.
        assert!(
            Cli::try_parse_from([
                "permguard",
                "migrate",
                "events",
                "--volume",
                "/volume",
                "--backup",
                "snapshot-1",
            ])
            .is_err()
        );
    }

    #[test]
    fn the_command_line_names_the_decision_archive() {
        let parsed = Cli::try_parse_from([
            "permguard",
            "migrate",
            "decisions",
            "--volume",
            "/volume",
            "--backup",
            "snapshot-1",
            "--legacy",
            "custom/spool",
        ])
        .expect("parsed");
        assert_eq!(
            parsed.command,
            Some(Command::Migrate {
                what: MigrateCommand::Decisions {
                    volume: PathBuf::from("/volume"),
                    backup: "snapshot-1".to_owned(),
                    legacy: Some(PathBuf::from("custom/spool")),
                },
            })
        );
    }
}
