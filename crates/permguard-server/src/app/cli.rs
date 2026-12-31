// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The command line of a composed server: the parser, the commands that run with no server, and
//! the exit status of each outcome. Selected with `cli`: a server assembled from the kit by a
//! program that parses nothing links none of it.

use std::io::{self, Write};
use std::path::Path;
use std::process::ExitCode;

use anyhow::{Context, Result, bail};
use clap::{Command as ClapCommand, CommandFactory, FromArgMatches};

use permguard_core::Config;
use permguard_host::streams::StreamVerifier;

use super::{App, VerifiedTree};
use crate::banner::Banner;
use crate::command::{
    Action, AuditCommand, Cli, Command, KeysCommand, StreamsCommand, VolumeCommand,
};
use crate::logging;

/// The command over the streams' directories, which only a build that carries streams has.
const STREAMS: &str = "streams";

impl App {
    /// Supplies how this build checks an audit trail.
    ///
    /// A build that registers none says so when asked, rather than reporting a trail as sound
    /// because nothing looked at it.
    pub fn with_audit_verifier<F>(mut self, verifier: F) -> Self
    where
        F: Fn(&Path, Option<&Path>, Option<&Path>) -> Result<String> + Send + Sync + 'static,
    {
        self.audit_verifier = Some(Box::new(verifier));

        self
    }

    /// Supplies how this build checks a stream's directory: the verifier of each Plane that carries
    /// streams. A build with none has no `streams` command.
    pub fn with_stream_verifiers(mut self, verifiers: Vec<Box<dyn StreamVerifier>>) -> Self {
        self.stream_verifiers = verifiers;

        self
    }

    /// Supplies the content-addressed trees the planes keep, which `volume verify` checks beside
    /// every journal of the storage library.
    pub fn with_verified_trees(mut self, trees: Vec<VerifiedTree>) -> Self {
        self.verified_trees = trees;

        self
    }

    /// Supplies how this build exports a key ring's public keys as a JWKS document.
    ///
    /// A build that registers none says so when asked, rather than pretending it cannot reach a ring
    /// it simply was not told how to read.
    pub fn with_keys_exporter<F>(mut self, exporter: F) -> Self
    where
        F: Fn(&Path) -> Result<String> + Send + Sync + 'static,
    {
        self.keys_exporter = Some(Box::new(exporter));

        self
    }

    /// Stamps this application's identity and version onto a `clap` command.
    ///
    /// A build that defines its own parser calls this so its usage text, description, and `--version`
    /// match the product it actually is.
    pub fn decorate(&self, command: ClapCommand) -> ClapCommand {
        // `bin_name` too: clap otherwise names the program after `argv[0]`, `<name>.exe` on
        // Windows, in some help and not in the rest.
        command
            .name(self.identity().binary_name())
            .bin_name(self.identity().binary_name())
            .about(self.identity().about())
            .version(self.build_settings().version())
    }

    /// Parses this application's own command set, exiting the process on a usage error.
    pub fn parse(&self) -> Cli {
        match self.parse_from(std::env::args_os()) {
            Ok(cli) => cli,
            Err(error) => error.exit(),
        }
    }

    /// Parses `arguments`, the program's name first, as [`Self::parse`] parses the process's.
    pub fn parse_from<I, T>(&self, arguments: I) -> std::result::Result<Cli, clap::Error>
    where
        I: IntoIterator<Item = T>,
        T: Into<std::ffi::OsString> + Clone,
    {
        let mut command = self.decorate(Cli::command());
        let carries_streams = !self.stream_verifiers.is_empty();
        if !carries_streams {
            // No Plane of this build carries a stream: the command is not listed, and whatever
            // follows its name is not read.
            command = command.mut_subcommand(STREAMS, |_| {
                ClapCommand::new(STREAMS)
                    .hide(true)
                    .disable_help_flag(true)
                    .arg(
                        clap::Arg::new("rest")
                            .num_args(0..)
                            .trailing_var_arg(true)
                            .allow_hyphen_values(true),
                    )
            });
        }
        let matches = command.try_get_matches_from_mut(arguments)?;
        if !carries_streams && matches.subcommand_name() == Some(STREAMS) {
            return Err(command.error(
                clap::error::ErrorKind::InvalidSubcommand,
                format!("unrecognized subcommand '{STREAMS}'"),
            ));
        }

        Cli::from_arg_matches(&matches)
    }

    /// Parses the command line and runs what it resolved to, mapping the outcome to an exit code.
    pub async fn run(self) -> ExitCode {
        let action = self.parsed_action();

        let ran = match self.drained(&action).await {
            Some(drained) => drained,
            None => match self.config_for(&action) {
                Ok(config) => self.run_configured(&action, &config).await,
                Err(error) => Err(error),
            },
        };
        self.exit_code(ran)
    }

    /// [`App::run`] on a Tokio runtime of its own, built once the configuration is read: its
    /// blocking threads are [`Config::runtime_blocking_threads`], so every pool the process can
    /// hold runs at once without waiting on another (D-004). A process's entry point calls it
    /// before any runtime exists; a program that runs one of its own calls [`App::run`].
    pub fn run_on_own_runtime(self) -> ExitCode {
        let action = self.parsed_action();
        // `drain` reads no configuration: the runtime nothing sizes serves it.
        let configured = match &action {
            Action::Named(Command::Drain { .. }) => None,
            _ => match self.config_for(&action) {
                Ok(config) => Some(config),
                Err(error) => return self.exit_code(Err(error)),
            },
        };
        let threads = configured.as_ref().map_or(
            permguard_core::config::RUNTIME_BLOCKING_THREADS,
            Config::runtime_blocking_threads,
        );
        let runtime = match tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .max_blocking_threads(threads)
            .build()
        {
            Ok(runtime) => runtime,
            Err(error) => {
                return self.exit_code(
                    Err(error).context(format!("starting a runtime of {threads} blocking threads")),
                );
            }
        };
        let ran = runtime.block_on(async {
            match &configured {
                Some(config) => self.run_configured(&action, config).await,
                None => self.drained(&action).await.unwrap_or(Ok(())),
            }
        });
        // The run has ended within its shutdown budget: blocking work still under way past it,
        // such as a call to a peer that never answered and the stop gave up on, is abandoned, not
        // waited for, so the process exits when the budget says (req5 P2).
        runtime.shutdown_background();
        self.exit_code(ran)
    }

    /// The action the command line resolved to, exiting the process on a usage error.
    fn parsed_action(&self) -> Action {
        match self.parse().action() {
            Some(action) => action,
            None => Cli::command()
                .error(
                    clap::error::ErrorKind::MissingRequiredArgument,
                    "a configuration file is required to start the server",
                )
                .exit(),
        }
    }

    /// The exit status of a run, its error said on standard error first.
    fn exit_code(&self, ran: Result<()>) -> ExitCode {
        match ran {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("{}: {error:#}", self.identity().binary_name());

                exit_code_of(&error)
            }
        }
    }

    /// Runs `drain`, which is a signal and nothing else: no configuration to read, no log pipeline
    /// to start, so nothing in the container's environment can stop a `preStop` hook from asking.
    /// `None` for any other action.
    async fn drained(&self, action: &Action) -> Option<Result<()>> {
        let Action::Named(Command::Drain { pid, wait }) = action else {
            return None;
        };
        let mut out = io::stdout();
        Some(
            async {
                crate::prestop::drain(*pid, std::time::Duration::from_secs(*wait), &mut out)
                    .await?;
                out.flush().context("flushing standard output")
            }
            .await,
        )
    }

    /// Installs the log subscriber `config` asks for, then runs the action.
    ///
    /// Installing a subscriber is a process-global effect, so it happens here and only here: this is
    /// the path a process takes exactly once. [`App::dispatch`] deliberately does not do it, because a
    /// test or a downstream command may take that path more than once in the same process.
    async fn run_configured(&self, action: &Action, config: &Config) -> Result<()> {
        // The collector's headers are a secret reference, resolved here, once, from the store the
        // configuration names (`req4-egress-proxy-otlp-tls.md` Part 1, Headers); a build that
        // composed its own store resolves them from it.
        let store = if config.otel_enabled() && config.otel_headers_ref().is_some() {
            self.composition.secrets_for(config)?
        } else {
            None
        };
        // Held for the whole run: dropping it flushes and shuts down the
        // OTLP pipeline, when one was turned on.
        let _telemetry = logging::install(config, store.as_deref().or(self.composition.secrets()))?;
        logging::count_drops_into(self.metrics().clone());

        let mut out = io::stdout();

        self.execute(action, config, &mut out).await?;
        out.flush().context("flushing standard output")?;

        Ok(())
    }

    /// Runs one action, writing whatever it produces to standard output.
    ///
    /// The output stream is not held locked across the run: the log subscriber writes to the same
    /// stream, possibly from another thread, and a lock held for the whole run would block it.
    pub async fn dispatch(&self, action: &Action) -> Result<()> {
        let mut out = io::stdout();

        self.dispatch_to(action, &mut out).await?;
        out.flush().context("flushing standard output")?;

        Ok(())
    }

    /// Runs one action against a caller-provided output stream.
    pub async fn dispatch_to(&self, action: &Action, out: &mut dyn Write) -> Result<()> {
        if let Action::Named(Command::Drain { pid, wait }) = action {
            return crate::prestop::drain(*pid, std::time::Duration::from_secs(*wait), out).await;
        }
        let config = self.config_for(action)?;

        self.execute(action, &config, out).await
    }

    /// Runs one action against a config that has already been built.
    async fn execute(&self, action: &Action, config: &Config, out: &mut dyn Write) -> Result<()> {
        // A command that acts on a volume has nothing to act on where the process keeps none
        // (iteration 03, decision E19): it is refused, never run on whatever directory it names.
        if let Some(what) = acts_on_a_volume(action)
            && !config.storage_backend().has_volume()
        {
            anyhow::bail!(permguard_core::volume::unsupported_command(
                config.storage_backend(),
                what
            ));
        }
        match action {
            Action::Serve(args) => {
                self.composition
                    .serve(config, args.config_file(), out)
                    .await
            }
            Action::Named(Command::Version) => self.version(config, out),
            Action::Named(Command::Audit {
                what:
                    AuditCommand::Verify {
                        directory,
                        keys,
                        checkpoint,
                    },
            }) => self.verify_audit(directory, keys.as_deref(), checkpoint.as_deref(), out),
            Action::Named(Command::Keys {
                what: KeysCommand::Export { directory },
            }) => self.export_keys(directory, out),
            Action::Named(Command::Streams {
                what:
                    StreamsCommand::Verify {
                        directory,
                        keys,
                        run_keys,
                    },
            }) => self.verify_streams(directory, keys, run_keys.as_deref(), out),
            Action::Named(Command::Volume {
                what:
                    VolumeCommand::Claim {
                        volume,
                        generation,
                        next,
                        create,
                    },
            }) => match (generation, next) {
                (Some(generation), false) => claim_volume(volume, *generation, out),
                _ => advance_volume_claim(volume, *create, out),
            },
            Action::Named(Command::Volume {
                what: VolumeCommand::Verify { volume, sample },
            }) => verify_volume(volume, *sample, &self.verified_trees, out),
            Action::Named(Command::Drain { pid, wait }) => {
                crate::prestop::drain(*pid, std::time::Duration::from_secs(*wait), out).await
            }
        }
    }

    /// Checks an audit trail and reports what verifying it found.
    fn verify_audit(
        &self,
        directory: &Path,
        keys: Option<&Path>,
        checkpoint: Option<&Path>,
        out: &mut dyn Write,
    ) -> Result<()> {
        let verifier = self
            .audit_verifier
            .as_ref()
            .context("this build cannot check an audit trail")?;

        let summary = verifier(directory, keys, checkpoint)
            .with_context(|| format!("checking the audit trail in {}", directory.display()))?;

        writeln!(out, "{summary}").context("writing the result")?;

        Ok(())
    }

    /// `streams verify <dir> --keys <file> [--run-keys <file>]` (WP-5.7c): the report of the Plane
    /// that carries the stream the directory names, or of the first one where none does, and a
    /// [`NegativeCheck`](crate::command::NegativeCheck) when a check found an alteration.
    fn verify_streams(
        &self,
        directory: &Path,
        keys: &Path,
        run_keys: Option<&Path>,
        out: &mut dyn Write,
    ) -> Result<()> {
        let verifier = self
            .stream_verifiers
            .iter()
            .find(|verifier| verifier.describes(directory))
            .or(self.stream_verifiers.first())
            .context("this build cannot check a stream")?;

        let verdict = verifier.verify(directory, keys, run_keys)?;
        writeln!(out, "{}", verdict.report).context("writing the result")?;
        if verdict.findings > 0 {
            return Err(anyhow::Error::new(crate::command::NegativeCheck(format!(
                "the stream in {} does not verify: {} finding(s)",
                directory.display(),
                verdict.findings
            ))));
        }

        Ok(())
    }

    /// Prints a key ring's public keys as a JWKS document.
    fn export_keys(&self, directory: &Path, out: &mut dyn Write) -> Result<()> {
        let exporter = self
            .keys_exporter
            .as_ref()
            .context("this build cannot export a key ring")?;

        let document = exporter(directory)
            .with_context(|| format!("exporting the key ring in {}", directory.display()))?;

        writeln!(out, "{document}").context("writing the key set")?;

        Ok(())
    }

    /// Builds the effective config for one action, from every precedence layer.
    ///
    /// Every action shares the same layered config, so a command added later needs no loading logic
    /// of its own: it declares which layers it contributes and reads the result.
    pub fn config_for(&self, action: &Action) -> Result<Config> {
        let file = match action {
            Action::Serve(args) => Some(args.config_file()),
            Action::Named(_) => None,
        };

        self.composition.config_from(file, action.setting_inputs())
    }

    /// Runs the value-only `version` path: short banner, then the version. The server host stays idle.
    fn version(&self, config: &Config, out: &mut dyn Write) -> Result<()> {
        let banner = Banner::new(self.identity(), config);

        write!(out, "{}", banner.render_short()).context("writing the short banner")?;
        writeln!(out, "{}", config.version()).context("writing the version")?;

        Ok(())
    }
}

/// What `action` is, when it is a command that acts on a volume: a claim or a verification. On a
/// backend that keeps no volume these have nothing to act on (decision E19).
fn acts_on_a_volume(action: &Action) -> Option<&'static str> {
    match action {
        Action::Named(Command::Volume {
            what: VolumeCommand::Claim { .. },
        }) => Some("a volume claim"),
        Action::Named(Command::Volume {
            what: VolumeCommand::Verify { .. },
        }) => Some("a volume verification"),
        _ => None,
    }
}

/// The exit status of a failed run: an incomplete drain is its own status, `75`, so an
/// orchestrator never reads it as clean and never as an ordinary failure; a completed negative
/// check is `2`; anything else is `1`.
pub fn exit_code_of(error: &anyhow::Error) -> ExitCode {
    if error.chain().any(|cause| {
        cause
            .downcast_ref::<crate::command::NegativeCheck>()
            .is_some()
    }) {
        return ExitCode::from(2);
    }
    if error.chain().any(|cause| {
        cause
            .downcast_ref::<permguard_core::IncompleteDrain>()
            .is_some()
    }) {
        return ExitCode::from(permguard_core::EXIT_DRAIN_INCOMPLETE);
    }

    ExitCode::FAILURE
}

/// Records a new claim generation on the volume at `root`, as the orchestrator or the operator asks.
fn claim_volume(root: &Path, generation: u64, out: &mut dyn Write) -> Result<()> {
    let previous = permguard_host_core::storage::volume::set_claim(root, generation)
        .with_context(|| format!("claiming the volume at {}", root.display()))?;

    writeln!(
        out,
        "the volume at {} is claimed at generation {generation} (was {previous})",
        root.display()
    )
    .context("writing the result")?;

    Ok(())
}

/// Moves the claim of the volume at `root` one generation forward (TD-1).
fn advance_volume_claim(root: &Path, create: bool, out: &mut dyn Write) -> Result<()> {
    let advanced = permguard_host_core::storage::volume::advance_claim(root, create)
        .with_context(|| format!("claiming the volume at {}", root.display()))?;
    let id = permguard_core::encoding::hex(&advanced.volume_id);

    // The volume's id is printed too: a drain receipt names it, and the drain controller binds the
    // receipt to the volume this line says was claimed (TD-2).
    writeln!(
        out,
        "the volume at {} (id {id}) is claimed at generation {} (was {})",
        root.display(),
        advanced.generation,
        advanced.previous
    )
    .context("writing the result")?;

    Ok(())
}

/// Checks the volume at `root` offline, every journal of the storage library and every tree the
/// planes declare, and fails when anything is found. Holds the volume's lock throughout, so it never
/// reads beside a process that writes.
/// A path from the configuration file, resolved against the file's own directory when relative:
/// a key set travels with the file that names it.
fn verify_volume(
    root: &Path,
    sample: Option<u16>,
    trees: &[VerifiedTree],
    out: &mut dyn Write,
) -> Result<()> {
    use permguard_host_core::storage::verify::{self, Budget, Mode};

    let held = permguard_host_core::storage::volume::hold(root)
        .with_context(|| format!("holding the volume at {}", root.display()))?;
    let mode = match sample {
        None => Mode::Full,
        Some(per_mille) => Mode::Sample {
            per_mille,
            seed: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |elapsed| elapsed.as_secs()),
        },
    };
    let report = verify::volume(
        root,
        Some(held.generation()),
        trees,
        mode,
        &mut Budget::unbounded(),
    )
    .with_context(|| format!("verifying the volume at {}", root.display()))?;
    // Every entry is its owner's alone too (TS-5): what a start's hardening reports, a mode or an
    // access list others can reach, a link, a foreign file kind, judged offline (BUG-0324). Who
    // owns an entry is not judged here: the operator may verify as another user than the
    // server's, root included.
    let private = permguard_host_core::storage::private::inspect_access(root)
        .with_context(|| format!("verifying the volume at {} is private", root.display()))?;
    for finding in &report.findings {
        writeln!(out, "{}: {}", finding.path.display(), finding.what)
            .context("writing a finding")?;
    }
    for finding in &private.findings {
        writeln!(out, "{finding}").context("writing a finding")?;
    }
    if private.more > 0 {
        writeln!(out, "and {} more entries of the volume", private.more)
            .context("writing a finding")?;
    }
    let exposed = private.findings.len() as u64 + private.more;
    writeln!(
        out,
        "{} files and {} bytes checked, {} findings",
        report.files_checked,
        report.bytes_read,
        report.findings.len() as u64 + exposed
    )
    .context("writing the result")?;
    if !report.findings.is_empty() {
        bail!(
            "the volume at {} holds {} damaged files; nothing was repaired",
            root.display(),
            report.findings.len()
        );
    }
    if exposed > 0 {
        bail!(
            "the volume at {} holds {exposed} entries that are not its owner's alone; nothing \
             was changed",
            root.display()
        );
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use clap::Parser as _;

    use super::*;

    fn action(argv: &[&str]) -> Action {
        Cli::try_parse_from(argv)
            .expect("the command parses")
            .action()
            .expect("an action")
    }

    /// Decision E19: a claim and a verification act on a volume; the offline
    /// verifications of evidence an operator names do not.
    #[test]
    fn the_commands_that_act_on_a_volume_are_named() {
        for (argv, what) in [
            (
                &["permguard", "volume", "claim", "--volume", "v", "--next"][..],
                Some("a volume claim"),
            ),
            (
                &["permguard", "volume", "verify", "--volume", "v"][..],
                Some("a volume verification"),
            ),
            (&["permguard", "version"][..], None),
            (
                &["permguard", "keys", "export", "--directory", "d"][..],
                None,
            ),
        ] {
            assert_eq!(acts_on_a_volume(&action(argv)), what, "{argv:?}");
        }
    }
}
