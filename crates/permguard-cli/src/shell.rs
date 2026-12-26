// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! A whole command line: parsed, its target resolved, run and rendered, with its exit status. The
//! binary is [`run`] given the process's arguments and its standard streams; a program that
//! embeds the CLI calls [`run_captured`] and reads what a person would have read, byte for byte.
//! A program that is this CLI with commands of its own calls [`run_with`] and the [`Extensions`]
//! it adds.
//!
//! The Permguard command-line interface.
//!
//! # How a setting is decided
//!
//! A flag beats the environment, the environment beats the configuration file in
//! `~/.permguard/cli/config.yml`, and the file beats the default compiled in. `permguard config show`
//! reports which of those four each value came from, which is the question an operator asks when a
//! command talks to the wrong server.
//!
//! # Exit statuses
//!
//! They are an interface, and scripts depend on them, so they are documented here and tested:
//!
//! | Status | Meaning |
//! | -----: | ------- |
//! | `0` | the command succeeded, and every plane it asked about is ready |
//! | `2` | the command ran and its subject did not pass: planes answered and not all are ready, or cases failed |
//! | `64` | the command line, or something it named, was wrong: a certificate either side refused at the TLS handshake, or a scheme that does not match the listener, included (`EX_USAGE`) |
//! | `65` | data the command read is damaged at rest: an object of the local store that is not what its digest names; or the ledger holds a file this platform cannot hold, a name Windows reserves for a device (`EX_DATAERR`) |
//! | `69` | the plane could not answer right now — unreachable, no plane answered `inspect`, a ledger not mirrored yet, or one with no history yet — and retrying is reasonable (`EX_UNAVAILABLE`) |
//! | `70` | the command failed for an internal reason (`EX_SOFTWARE`) |
//!
//! `69` and `70` are the line between "wait" and "page somebody": a data plane that has not
//! mirrored a ledger yet answers `ledger_not_mirrored`, and one whose ledger has no history yet
//! `ledger_empty`; neither is anything the operator typed nor anything in this CLI, and the
//! second used to exit `70` beside a decode failure.
//!
//! The distinction between `69` and `2` is what makes `permguard inspect` usable as a gate: a
//! deployment that waits for `0` waits for a runtime that is actually serving, and can tell "not up
//! yet" apart from "up, still draining" while it waits; a plane that refuses the operator's
//! credential exits `64`, which no wait will change. `permguard test` draws the same line from
//! the other side: `2` is a workspace whose cases did not all pass, which is not the CLI failing —
//! it did exactly what it was asked, and the answer is no.

use std::process::ExitCode;

use crate::args::{Cli, Command, Globals, HostAction, IdentityAction};
use crate::commands::catalog::{CatalogAction, catalog_command};
use crate::commands::config::config_command;
use crate::commands::inspect::inspect_command;
use crate::commands::workspace::{WorkspaceOp, workspace_command};
use crate::session::render;
use crate::trace::Trace;

pub use crate::output::{OutputFormat, Report, printable};

pub use crate::failure::{
    EXIT_NOT_READY, EXIT_READY, EXIT_SOFTWARE, EXIT_UNAVAILABLE, EXIT_UNREACHABLE, EXIT_USAGE,
    Failure,
};
use crate::{args, commands, version};

/// The exit status and the code a workspace refusal carries by itself, whatever remote the
/// command talked to; `None` for a refusal the command's own mapping decides. What `clone`,
/// `checkout` and `pull` exit with when the ledger holds a file this platform cannot hold: `65`,
/// `name_unportable` (BUG-0427).
pub fn workspace_refusal(error: &crate::engine::workspace::WorkspaceError) -> Option<(u8, String)> {
    Failure::of_workspace(error).map(|failure| (failure.status, failure.code))
}

/// What a captured command line wrote, and the status the binary would have exited with.
#[derive(Debug, Default)]
pub struct Captured {
    /// What the command answered: its report, its help, its version.
    pub stdout: Vec<u8>,
    /// What it said beside: a failure, a warning, the narration of `--verbose`.
    pub stderr: Vec<u8>,
    /// The exit status, as the table of this module documents it.
    pub status: u8,
}

/// What a command a program adds answers: its exit status, or the refusal the CLI reports as it
/// reports its own, in the format the command line asked for.
type Handler = dyn Fn(&Invocation<'_>) -> Result<ExitCode, Failure>;

/// What a command a program added is run with: its own matches, the global flags included, and
/// the run's output, written as the CLI's own commands write theirs.
pub struct Invocation<'a> {
    matches: &'a clap::ArgMatches,
    format: OutputFormat,
    trace: Trace,
}

impl Invocation<'_> {
    /// The matches of the command, the global flags included.
    pub fn matches(&self) -> &clap::ArgMatches {
        self.matches
    }

    /// The format the command line asked for, with `-o`.
    pub fn format(&self) -> OutputFormat {
        self.format
    }

    /// Writes `report` to the run's output in the format asked for, as every command of the CLI
    /// writes its answer: an output closed early, `| head -1`, is not a failure.
    pub fn emit<R: Report>(&self, report: &R) -> Result<(), Failure> {
        render(report, self.format, &self.trace)
    }
}

/// Environment variable holding a comma-separated allowlist of top-level commands to keep enabled
/// at runtime (e.g. `zones,ledgers,init,remote,checkout,pull,validate,plan,apply,check,objects`).
/// `help` and `version` are always preserved.
pub const ENV_ENABLE_COMMANDS: &str = "PERMGUARD_CLI_ENABLE_COMMANDS";

/// Environment variable holding a comma-separated denylist of command paths to hide and disable at
/// runtime (e.g. `host,database,tenants,authority,completions` or `host grants`).
pub const ENV_DISABLE_COMMANDS: &str = "PERMGUARD_CLI_DISABLE_COMMANDS";

/// What a program changes of this CLI, for [`run_with`] (`req1-iam-community.md` Extension points
/// for Enterprise, CLI): the commands it adds beside the CLI's own, parsed by the same parser and
/// listed in the same help; the commands of the CLI it withholds, gone from the help, the completion
/// and the parser as if never declared; and those it replaces, each keeping its path and run by the
/// program in place of the CLI's.
///
/// Each handler is given the matches of its own command, the global flags included, and nothing
/// of the CLI's own commands is run. The program is wrong, not the command line, and so it is
/// refused before the command line is parsed, with `70`, when a command it adds takes a name or an
/// alias the CLI already answers to, one of its own or one added before; when it withholds or
/// replaces a path the CLI does not have; when it names a path twice, or one inside another it
/// names; or when the command it puts at a path is named otherwise. The forms the CLI refuses as
/// removed, `--endpoint` among them, are refused on every command line, an added command's
/// included.
#[derive(Default)]
pub struct Extensions {
    commands: Vec<(clap::Command, Box<Handler>)>,
    withheld: Vec<&'static str>,
    runtime_withheld: Vec<String>,
    runtime_enable: Option<Vec<String>>,
    replaced: Vec<(&'static str, clap::Command, Box<Handler>)>,
    title: Option<&'static str>,
}

/// The name of the command tree's root.
const ROOT: &str = "permguard";

/// The command names a path is written with, `authority identities`.
fn words(path: &str) -> Vec<&str> {
    path.split_whitespace().collect()
}

/// The command at `path` of `tree`, by name, aliases aside.
fn at<'a>(tree: &'a clap::Command, path: &[&str]) -> Option<&'a clap::Command> {
    path.iter().try_fold(tree, |command, name| {
        command
            .get_subcommands()
            .find(|subcommand| subcommand.get_name() == *name)
    })
}

/// `tree`, named `named`, without the command at `path` below it: its parent built again without
/// it.
fn withheld(mut tree: clap::Command, named: &str, path: &[&str]) -> clap::Command {
    match path {
        [] => tree,
        [name] => args::without(&tree, named, name),
        [first, rest @ ..] => {
            if let Some(child) = tree
                .get_subcommands_mut()
                .find(|subcommand| subcommand.get_name() == *first)
            {
                *child = withheld(child.clone(), first, rest);
            }
            tree
        }
    }
}

/// `tree` with `command` at `path`, in the place and the order of the one it replaces.
fn replaced(mut tree: clap::Command, path: &[&str], command: &clap::Command) -> clap::Command {
    let mut slot = Some(&mut tree);
    for name in path {
        slot = slot.and_then(|parent| {
            parent
                .get_subcommands_mut()
                .find(|subcommand| subcommand.get_name() == *name)
        });
    }
    if let Some(slot) = slot {
        *slot = command.clone().display_order(slot.get_display_order());
    }
    tree
}

impl Extensions {
    /// Names the program in the banner, every help's and `version`'s, on the line where the
    /// community CLI says what it is: one line, not empty, or the program is refused with `70`
    /// before the command line is parsed.
    #[must_use]
    pub fn title(mut self, title: &'static str) -> Self {
        self.title = Some(title);
        self
    }

    /// What is wrong with the title, if one is given and it is not one line of text.
    fn wrong_title(&self) -> Option<&'static str> {
        let title = self.title?;
        if title.trim().is_empty() {
            Some("the title this program gives the banner is empty")
        } else if title.contains(['\n', '\r']) {
            Some("the title this program gives the banner spans more than one line")
        } else {
            None
        }
    }

    /// Adds `command`, run by `handler` when the command line names it.
    #[must_use]
    pub fn command(
        mut self,
        command: clap::Command,
        handler: impl Fn(&Invocation<'_>) -> Result<ExitCode, Failure> + 'static,
    ) -> Self {
        self.commands.push((command, Box::new(handler)));
        self
    }

    /// Withholds the CLI's command at `path`, its names separated by spaces, `authority
    /// identities`: it and every command under it are gone from the help, the completion and the
    /// parser, and a command line that names it is answered as one naming a command that does not
    /// exist.
    #[must_use]
    pub fn withhold(mut self, path: &'static str) -> Self {
        self.withheld.push(path);
        self
    }

    /// Applies runtime command visibility filters from [`ENV_ENABLE_COMMANDS`] and
    /// [`ENV_DISABLE_COMMANDS`]. Unknown or already-withheld paths are ignored so the same
    /// bootstrap configuration works across Community, Enterprise, and WASM environments.
    #[must_use]
    pub fn withhold_env(self) -> Self {
        let enable = std::env::var(ENV_ENABLE_COMMANDS).ok();
        let disable = std::env::var(ENV_DISABLE_COMMANDS).ok();
        self.withhold_lists(enable.as_deref(), disable.as_deref())
    }

    /// Applies explicit comma-separated `enable` (allowlist of top-level commands; `help` and
    /// `version` are always kept) and `disable` (denylist of command or subcommand paths) filters.
    #[must_use]
    pub fn withhold_lists(mut self, enable: Option<&str>, disable: Option<&str>) -> Self {
        if let Some(raw) = enable {
            let parsed: Vec<String> = raw
                .split(',')
                .map(|entry| entry.trim().to_ascii_lowercase())
                .filter(|entry| !entry.is_empty())
                .collect();
            if !parsed.is_empty() {
                self.runtime_enable = Some(parsed);
            }
        }
        if let Some(raw) = disable {
            for entry in raw.split(',') {
                let trimmed = entry.trim();
                if !trimmed.is_empty() {
                    self.runtime_withheld.push(trimmed.to_owned());
                }
            }
        }
        self
    }

    /// Replaces the CLI's command at `path` with `command`, run by `handler`: it keeps the path,
    /// so `command` is named as the path's last command is, and the CLI's is never run.
    #[must_use]
    pub fn replace(
        mut self,
        path: &'static str,
        command: clap::Command,
        handler: impl Fn(&Invocation<'_>) -> Result<ExitCode, Failure> + 'static,
    ) -> Self {
        self.replaced.push((path, command, Box::new(handler)));
        self
    }

    /// The first name or alias of an added command that the tree before it already answers to.
    fn taken(&self) -> Option<String> {
        if self.commands.is_empty() {
            return None;
        }
        let mut known = args::command();
        for (command, _) in &self.commands {
            let names = std::iter::once(command.get_name()).chain(command.get_all_aliases());
            for name in names {
                if known.find_subcommand(name).is_some() {
                    return Some(name.to_owned());
                }
            }
            known = known.subcommand(command.clone());
        }
        None
    }

    /// What is wrong with the paths the program withholds and replaces: one the CLI does not
    /// have, one named twice or inside another, or a replacement named otherwise than its path.
    fn wrong_path(&self) -> Option<String> {
        let declared = args::declared();
        let named = self
            .withheld
            .iter()
            .map(|path| (path, "withholds", None))
            .chain(
                self.replaced
                    .iter()
                    .map(|(path, command, _)| (path, "replaces", Some(command))),
            );
        let mut seen: Vec<Vec<&str>> = Vec::new();
        for (path, verb, command) in named {
            let path_words = words(path);
            if path_words.is_empty() || at(&declared, &path_words).is_none() {
                return Some(format!(
                    "`{path}`, which this program {verb}, is not a command of the CLI"
                ));
            }
            if let Some(before) = seen.iter().find(|before| {
                path_words.starts_with(before.as_slice()) || before.starts_with(&path_words)
            }) {
                return Some(format!(
                    "`{path}`, which this program {verb}, is named beside `{}`: name each \
                     command once",
                    before.join(" ")
                ));
            }
            if let (Some(command), Some(last)) = (command, path_words.last())
                && command.get_name() != *last
            {
                return Some(format!(
                    "the command this program puts at `{path}` is named `{}`: it keeps the \
                     path's name, `{last}`",
                    command.get_name()
                ));
            }
            seen.push(path_words);
        }
        None
    }

    /// The whole command tree: the CLI's own commands, those withheld taken away and those
    /// replaced put in place, then the added ones, then any runtime enable/disable filters.
    fn tree(&self) -> clap::Command {
        args::command_with(|mut tree| {
            for path in &self.withheld {
                tree = withheld(tree, ROOT, &words(path));
            }
            for (path, command, _) in &self.replaced {
                tree = replaced(tree, &words(path), command);
            }
            tree = tree.subcommands(self.commands.iter().map(|(command, _)| command.clone()));
            if let Some(enabled) = &self.runtime_enable {
                let to_drop: Vec<String> = tree
                    .get_subcommands()
                    .map(|sub| sub.get_name().to_owned())
                    .filter(|name| {
                        name != "help"
                            && name != "version"
                            && !enabled.iter().any(|allowed| allowed == name)
                    })
                    .collect();
                for name in to_drop {
                    tree = withheld(tree, ROOT, &[name.as_str()]);
                }
            }
            for path in &self.runtime_withheld {
                let path_words = words(path);
                if !path_words.is_empty() && at(&tree, &path_words).is_some() {
                    tree = withheld(tree, ROOT, &path_words);
                }
            }
            tree
        })
    }

    /// The handler of the command the command line matched, an added or a replaced one, with its
    /// own matches: the deepest of the line's commands a program answers.
    fn handler<'m>(
        &self,
        matches: &'m clap::ArgMatches,
    ) -> Option<(&Handler, &'m clap::ArgMatches)> {
        let mut path: Vec<&str> = Vec::new();
        let mut current = matches;
        while let Some((name, own)) = current.subcommand() {
            path.push(name);
            if let [name] = path.as_slice()
                && let Some((_, handler)) = self
                    .commands
                    .iter()
                    .find(|(command, _)| command.get_name() == *name)
            {
                return Some((handler.as_ref(), own));
            }
            if let Some((_, _, handler)) = self
                .replaced
                .iter()
                .find(|(replaced, _, _)| words(replaced) == path)
            {
                return Some((handler.as_ref(), own));
            }
            current = own;
        }
        None
    }
}

/// Runs one command line on this process's standard streams, colour as the terminal allows, and
/// answers with its exit status. `args` is the whole command line, the program's name first.
pub fn run<I, T>(args: I) -> ExitCode
where
    I: IntoIterator<Item = T>,
    T: Into<std::ffi::OsString> + Clone,
{
    run_with(args, Extensions::default())
}

/// [`run`], with the commands `extensions` adds beside the CLI's own, plus any runtime command
/// filters from [`ENV_ENABLE_COMMANDS`] / [`ENV_DISABLE_COMMANDS`].
pub fn run_with<I, T>(args: I, extensions: Extensions) -> ExitCode
where
    I: IntoIterator<Item = T>,
    T: Into<std::ffi::OsString> + Clone,
{
    let args: Vec<std::ffi::OsString> = args.into_iter().map(Into::into).collect();
    let extensions = extensions.withhold_env();
    with_headroom(move || run_command(args, &extensions))
}

/// Runs one command line into two buffers instead of the process's streams, `color` deciding
/// whether the output carries ANSI colours. Never prints, prompts, reads stdin or exits: what the
/// binary would have printed is in [`Captured`], with its status.
pub fn run_captured<I, T>(args: I, color: bool) -> Captured
where
    I: IntoIterator<Item = T>,
    T: Into<std::ffi::OsString> + Clone,
{
    capture(
        args.into_iter().map(Into::into).collect(),
        color,
        &Extensions::default(),
    )
}

fn capture(args: Vec<std::ffi::OsString>, color: bool, extensions: &Extensions) -> Captured {
    let capture = crate::streams::Capture::new(color);
    let buffers = capture.clone();
    let code = crate::streams::with_capture(capture, move || {
        with_headroom(move || run_command(args, extensions))
    });
    let (stdout, stderr) = buffers.take();

    Captured {
        stdout,
        stderr,
        status: status_of(code),
    }
}

/// The number an exit code carries: `ExitCode` hides it, and a captured run reports it.
fn status_of(code: ExitCode) -> u8 {
    (0..=u8::MAX)
        .find(|status| ExitCode::from(*status) == code)
        .unwrap_or(EXIT_SOFTWARE)
}

fn with_headroom(command: impl FnOnce() -> ExitCode) -> ExitCode {
    // Claimed once, for the whole command: a policy engine guards its own recursion by asking how
    // much stack is left, and on a musl build — which every Linux release is — the answer for the
    // process's first thread is the pages that happen to be mapped rather than the stack it has.
    // An engine that believes it has 128 KiB declines to parse, deserialize or evaluate anything
    // at all, so `permguard test` answered "recursion limit reached" on Linux for policies that
    // passed everywhere else. Claiming the room here covers every call this command makes; the
    // engine boundaries in `permguard-languages` cover the threads it hands work to.
    permguard_languages::headroom::with(command)
}

fn run_command(args: Vec<std::ffi::OsString>, extensions: &Extensions) -> ExitCode {
    crate::banner::with_title(extensions.title, || run_line(args, extensions))
}

fn run_line(args: Vec<std::ffi::OsString>, extensions: &Extensions) -> ExitCode {
    // The format the line asked for, read before clap: a line clap refuses never reaches the
    // parsed `-o`, and its refusal is still a document under `-o json` (BUG-0294).
    let asked = asked_format(&args);
    // Two commands under one name would leave the parser to pick one: the program that added the
    // second is refused, whatever the line, so it fails the first time it is run.
    if let Some(wrong) = extensions.wrong_title() {
        return ExitCode::from(Failure::internal(wrong).report(asked));
    }
    if let Some(wrong) = extensions.wrong_path() {
        return ExitCode::from(Failure::internal(wrong).report(asked));
    }
    if let Some(name) = extensions.taken() {
        return ExitCode::from(
            Failure::internal(format!(
                "the command `{name}` this program adds is already a command of the CLI: \
                 give it another name"
            ))
            .report(asked),
        );
    }
    // A removed setting is refused with what replaces it, never ignored or met with a generic
    // parse error (`req1-iam-community.md`, CL Configuration).
    if let Some(removed) = removed_setting(&args, |name| std::env::var_os(name).is_some())
        .or_else(|| removed_form(&args))
    {
        return ExitCode::from(Failure::usage(removed).report(asked));
    }
    // Parsed by hand so that a wrong command line exits `EX_USAGE` rather than clap's default of
    // 2 — which is a status this CLI has already given a meaning of its own.
    let matches = match extensions.tree().try_get_matches_from(args) {
        Ok(matches) => matches,
        Err(error) => {
            let requested = !error.use_stderr();
            print_clap(&error, asked);

            // `--help` and `--version` are errors only in clap's plumbing: the user asked, and got
            // what they asked for.
            return ExitCode::from(if requested { EXIT_READY } else { EXIT_USAGE });
        }
    };

    // `permguard help zones create` asks what `permguard zones create -h` asks, and is answered the
    // same way — here rather than in `run`, because the stand-in that parsed it deliberately has no
    // variant in `Command` to be derived into.
    if let Some(path) = args::help_request(&matches) {
        return print_help(&path, extensions, asked);
    }

    // A command a program added or replaced is the program's to run, on its own matches;
    // `--version` beside it is answered as beside any other command, with the version.
    let added = extensions.handler(&matches);
    let parsed = match added {
        Some((handler, own)) if !matches.get_flag("version") => {
            let format = matches
                .get_one::<OutputFormat>("output")
                .copied()
                .unwrap_or(asked);
            let invocation = Invocation {
                matches: own,
                format,
                trace: Trace::new(matches.get_flag("verbose")),
            };
            return handler(&invocation)
                .unwrap_or_else(|failure| ExitCode::from(failure.report(format)));
        }
        Some(_) => {
            <Globals as clap::FromArgMatches>::from_arg_matches(&matches).map(|globals| Cli {
                globals,
                version: true,
                command: None,
            })
        }
        None => <Cli as clap::FromArgMatches>::from_arg_matches(&matches),
    };
    let cli = match parsed {
        Ok(cli) => cli,
        Err(error) => {
            let requested = !error.use_stderr();
            print_clap(&error, asked);

            // `--help` and `--version` are errors only in clap's plumbing: the user asked, and got
            // what they asked for.
            return ExitCode::from(if requested { EXIT_READY } else { EXIT_USAGE });
        }
    };

    let format = cli.globals.output;

    // The catalogue of languages this binary carries, checked before any command reads policy: a
    // build whose registries collide would classify a workspace's files by whichever language a
    // lookup happened to reach first (LANG-12).
    if let Err(collision) = permguard_languages::registry::check_registry() {
        return ExitCode::from(
            Failure::internal(format!(
                "this build's language catalogue is inconsistent: {collision}"
            ))
            .report(format),
        );
    }

    let globals = cli.globals.clone();
    match dispatch(cli, extensions) {
        Ok(code) => code,
        Err(failure) => {
            crate::client_token::forget_refused(&globals, &failure.code);
            ExitCode::from(failure.report(format))
        }
    }
}

/// An Authority Plane's address the CLI does not take and an operator may still give,
/// `--authority-endpoint` on the command line or `PERMGUARD_AUTHORITY_ENDPOINT` in the environment
/// (`is_set`), answered with what is given instead: the Platform Plane's address, since the
/// Platform Plane names the Authority Plane.
fn removed_setting(args: &[std::ffi::OsString], is_set: impl Fn(&str) -> bool) -> Option<String> {
    let named = args
        .iter()
        .skip(1)
        .filter_map(|arg| arg.to_str())
        .take_while(|arg| *arg != "--")
        .any(|arg| arg == "--authority-endpoint" || arg.starts_with("--authority-endpoint="));
    let replaced = "the Platform Plane names the Authority Plane: give its address with \
                    `--platform-endpoint`, `PERMGUARD_PLATFORM_ENDPOINT` or \
                    `auth.client.platform_endpoint`";
    if named {
        return Some(format!("`--authority-endpoint` is removed: {replaced}"));
    }
    is_set("PERMGUARD_AUTHORITY_ENDPOINT")
        .then(|| format!("`PERMGUARD_AUTHORITY_ENDPOINT` is removed: {replaced}"))
}

/// A form the CLI does not have and an operator may still type, answered with the command that
/// does it (`req1-iam-community.md` What goes away, Memberships, CL CLI): the pins between Hosts
/// and the invitations, `host identity pin`, `--pin-fingerprint`, `--coordinator-address`,
/// `host members invite` and `host members join`; and `host audit checkpoints --membership`, a
/// task Hosts do not run.
fn removed_form(args: &[std::ffi::OsString]) -> Option<String> {
    let words: Vec<&str> = args
        .iter()
        .skip(1)
        .filter_map(|arg| arg.to_str())
        .take_while(|arg| *arg != "--")
        .collect();
    let follows = |command: &[&str]| {
        words
            .windows(command.len())
            .position(|window| window == command)
            .map(|at| &words[at + command.len()..])
    };
    if follows(&["host", "audit", "checkpoints"]).is_some_and(|rest| {
        rest.iter()
            .any(|arg| *arg == "--membership" || arg.starts_with("--membership="))
    }) {
        return Some(
            "`host audit checkpoints --membership` is removed with the task `audit.checkpoints`: \
             every Host ships its trails to the Audit Plane the Platform Plane names \
             (`audit.ship`); `permguard audit trails --tenant <tenant>` and `permguard audit \
             export` read them there"
                .to_owned(),
        );
    }
    let proved = "the Control Plane a space follows is the one `dataPlane.control` names, proved by \
                  its credential under the published Identity Sources, and each \
                  session carries the space's token";
    if follows(&["host", "identity", "pin"]).is_some() {
        return Some(format!(
            "`host identity pin` is removed: Hosts trust no pin, {proved}; \
             `permguard host identity verify <url> --identifier <identifier>` proves one"
        ));
    }
    if words
        .iter()
        .any(|arg| *arg == "--pin-fingerprint" || arg.starts_with("--pin-fingerprint="))
    {
        return Some(format!("`--pin-fingerprint` is removed: {proved}"));
    }
    let granted = "invitations are gone: a Control Plane's operator grants an identifier prefix, \
                   `permguard host members grants create --space <Control Plane> --prefix \
                   <prefix> --selector <selector> --tasks <file> --approval automatic|manual`, \
                   and each Data Plane's Host joins at start, with its space's token, the Control \
                   Plane `dataPlane.control` names";
    if follows(&["host", "members", "invite"]).is_some() {
        return Some(format!("`host members invite` is removed: {granted}"));
    }
    if follows(&["host", "members", "join"]).is_some() {
        return Some(format!("`host members join` is removed: {granted}"));
    }
    if words
        .iter()
        .any(|arg| *arg == "--coordinator-address" || arg.starts_with("--coordinator-address="))
    {
        return Some(format!("`--coordinator-address` is removed: {proved}"));
    }
    removed_command(&words)
}

/// A command or a flag the CLI does not have and an operator may still type, answered with the
/// command that does it (`req1-iam-community.md` CL CLI): no such form stays as an alias.
fn removed_command(words: &[&str]) -> Option<String> {
    let follows = |command: &[&str]| {
        words
            .windows(command.len())
            .position(|window| window == command)
            .map(|at| &words[at + command.len()..])
    };
    let flag = |name: &str| {
        words
            .iter()
            .any(|arg| *arg == name || arg.starts_with(&format!("{name}=")))
    };
    if let Some(rest) = follows(&["host", "authority", "trust"])
        && let Some(step) = rest.first().filter(|step| matches!(**step, "plan" | "run"))
    {
        return Some(format!(
            "`host authority trust {step}` is removed: the trust is one command, `permguard host \
             authority trust --host <identifier> --identity <fingerprint>`, which under dual \
             control waits for another operator's `permguard host plans approve <plan>`"
        ));
    }
    if follows(&["authority", "scopes"]).is_some() {
        return Some(
            "`authority scopes` is removed: an identity's permissions are attached to it, \
             `permguard authority identities permissions list <name> --tenant <tenant>` and \
             `permguard authority identities permissions attach <name> --tenant <tenant> \
             --resource <destination> --permission <permission>@<selector>`"
                .to_owned(),
        );
    }
    if flag("--endpoint") {
        return Some(
            "`--endpoint` is removed: the Control Plane is named by its identifier, \
             `--control-plane <identifier>`, and `--control-endpoint <url>` overrides where it \
             is reached"
                .to_owned(),
        );
    }
    None
}

/// What clap says, where the binary would have said it: help and version on the output, a wrong
/// command line on the diagnostics, coloured by the stream it is written to (BUG-0247). Under
/// `-o json` or `-o yaml` a wrong command line is the same `{class, code, message}` document every
/// other refusal is (BUG-0294); help and version stay what they are.
fn print_clap(error: &clap::Error, asked: OutputFormat) {
    if error.use_stderr() && asked != OutputFormat::Terminal {
        let _ = Failure::usage(clap_message(error)).report(asked);
        return;
    }
    let rendered = error.render();
    let text = if clap_coloured(error.use_stderr()) {
        rendered.ansi().to_string()
    } else {
        rendered.to_string()
    };
    let _ = if error.use_stderr() {
        crate::streams::err(|out| std::io::Write::write_all(out, text.as_bytes()))
    } else {
        crate::streams::out(|out| std::io::Write::write_all(out, text.as_bytes()))
    };
}

/// Clap's refusal as one sentence: its first paragraph, without the `error: ` it starts with and
/// the usage and tip that follow. A missing subcommand, for which clap prints the help, is said.
fn clap_message(error: &clap::Error) -> String {
    use clap::error::ErrorKind;

    if matches!(
        error.kind(),
        ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand | ErrorKind::MissingSubcommand
    ) {
        return "a subcommand is required: see --help".to_owned();
    }
    let rendered = error.render().to_string();
    let first = rendered.split("\n\n").next().unwrap_or_default().trim();
    first.strip_prefix("error: ").unwrap_or(first).to_owned()
}

/// The `-o` or `--output` a command line names, wherever it names it; the terminal when it names
/// none or one that is not a format, which clap then refuses.
fn asked_format(args: &[std::ffi::OsString]) -> OutputFormat {
    let words: Vec<String> = args
        .iter()
        .map(|arg| arg.to_string_lossy().into_owned())
        .collect();
    let mut asked = None;
    for (at, word) in words.iter().enumerate() {
        let value = match word.as_str() {
            "-o" | "--output" => words.get(at + 1).map(String::as_str),
            other => other
                .strip_prefix("--output=")
                .or_else(|| other.strip_prefix("-o=")),
        };
        if let Some(value) = value {
            asked = Some(value.to_owned());
        }
        // `-ojson`, the short flag with its value attached.
        if let Some(value) = word.strip_prefix("-o")
            && !value.is_empty()
            && !value.starts_with('=')
            && !word.starts_with("--")
        {
            asked = Some(value.to_owned());
        }
    }
    match asked.as_deref() {
        Some("json") => OutputFormat::Json,
        Some("yaml" | "yml") => OutputFormat::Yaml,
        _ => OutputFormat::Terminal,
    }
}

/// Whether what clap says may be coloured: decided for the stream it is written to, the
/// diagnostics or the output, as clap decides it — `NO_COLOR`, `CLICOLOR_FORCE` and `CLICOLOR`
/// honoured — and by the capture's own decision in a captured run (BUG-0247).
fn clap_coloured(on_stderr: bool) -> bool {
    use std::io::IsTerminal as _;

    if crate::streams::current().is_some() {
        return crate::style::coloured();
    }
    if std::env::var_os("NO_COLOR").is_some_and(|value| !value.is_empty()) {
        return false;
    }
    if std::env::var_os("CLICOLOR_FORCE").is_some_and(|value| !value.is_empty() && value != "0") {
        return true;
    }
    if std::env::var_os("CLICOLOR").is_some_and(|value| value == "0") {
        return false;
    }
    if std::env::var("TERM").is_ok_and(|term| term == "dumb") {
        return false;
    }
    if on_stderr {
        std::io::stderr().is_terminal()
    } else {
        std::io::stdout().is_terminal()
    }
}

/// A command's help, on the output, coloured as clap colours `--help`.
fn print_command_help(command: &mut clap::Command) -> std::io::Result<()> {
    let rendered = command.render_help();
    let text = if clap_coloured(false) {
        rendered.ansi().to_string()
    } else {
        rendered.to_string()
    };
    crate::streams::out(|out| std::io::Write::write_all(out, text.as_bytes()))
}

/// Answers `permguard help [COMMAND]...` with the help the named command answers `-h` with: the
/// same bytes, on stdout, and a zero status. A name that is not a command is a usage error, told
/// the way clap tells it for a name typed without `help` in front.
///
/// The tree is built before it is walked so that each command already knows its own name in full —
/// otherwise `permguard help zones create` answers with a usage line reading `create`.
fn print_help(path: &[String], extensions: &Extensions, asked: OutputFormat) -> ExitCode {
    let mut root = extensions.tree();
    root.build();

    let mut current = &root;

    for name in path {
        let Some(found) = current.find_subcommand(name) else {
            print_clap(
                &current.clone().error(
                    clap::error::ErrorKind::InvalidSubcommand,
                    format!("unrecognized subcommand '{name}'"),
                ),
                asked,
            );

            return ExitCode::from(EXIT_USAGE);
        };

        current = found;
    }

    match print_command_help(&mut current.clone()) {
        Ok(()) => ExitCode::from(EXIT_READY),
        Err(error) => ExitCode::from(Failure::internal(error).report(OutputFormat::Terminal)),
    }
}

fn dispatch(cli: Cli, extensions: &Extensions) -> Result<ExitCode, Failure> {
    let globals = cli.globals;
    let trace = Trace::new(globals.verbose);
    let format = globals.output;

    // `--version` is answered by the command that answers `version`, so the two spellings cannot
    // drift apart and `-o json` works for both. A command named alongside it is not a conflict
    // worth an error: the question was asked, and it is answered.
    let command = match (cli.version, cli.command) {
        (true, _) => Command::Version,
        (false, Some(command)) => command,
        // A bare `permguard`, or global flags with no command. Neither is a usage error — the
        // question is "and now what?", and the help is its answer: stdout, status zero.
        // `print_help`, not `write_help`: clap styles the former like `--help` and renders the
        // latter plain, and the bare command must not be the one place the banner goes white.
        (false, None) => {
            print_command_help(&mut extensions.tree()).map_err(Failure::internal)?;

            return Ok(ExitCode::from(EXIT_READY));
        }
    };

    // `tenants fence exclude --data-plane` names the replica excluded, its own flag: never the
    // Data Plane a command talks to, which the global flag of the same name would be.
    let mut globals = globals;
    if let Command::Tenants {
        action:
            crate::args::TenantsAction::Fence {
                action: Some(crate::args::FenceAction::Exclude { .. }),
                ..
            },
    } = &command
    {
        globals.data_plane = None;
    }
    let (name, class) = target_of(&command);
    crate::target::check_class(name, class, &globals)?;

    match command {
        Command::Version => {
            render(&version::version(), format, &trace)?;

            Ok(ExitCode::from(EXIT_READY))
        }
        #[cfg(feature = "cli-bin")]
        Command::Completion { shell } => {
            // Raw generator source, straight to stdout: a shell evaluates this, so a banner or a
            // report wrapper would be syntax errors in someone's rc file.
            let mut script = Vec::new();
            clap_complete::generate(shell, &mut extensions.tree(), "permguard", &mut script);
            // A reader that stopped early, `| head -n 1`, closed the pipe on a script it had what
            // it wanted of: that is how a pipe ends, not a failure of this command (BUG-0248), as
            // every report already treats it.
            match crate::streams::out(|out| std::io::Write::write_all(out, &script)) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::BrokenPipe => {}
                Err(error) => return Err(Failure::internal(error)),
            }

            Ok(ExitCode::from(EXIT_READY))
        }
        Command::Config { action } => config_command(&globals, action, &trace),
        Command::Host {
            server_config,
            host,
            space,
            action,
        } => commands::host::host_command(
            &globals,
            server_config.as_deref(),
            (host.as_deref(), space.as_deref()),
            action,
            &trace,
        ),
        Command::Authority { action } => {
            commands::authority::authority_command(&globals, action, &trace)
        }
        #[cfg(feature = "volume-restore")]
        Command::Restore {
            server_config,
            action,
        } => commands::restore::restore_command(&globals, server_config.as_deref(), action, &trace),
        Command::Gc { space, action } => {
            commands::host_ops::gc_command(&globals, space.as_deref(), action, &trace)
        }
        Command::Reclaim {
            space,
            action: crate::args::ReclaimAction::Run(args),
        } => commands::reclaim::run(&globals, space.as_deref(), &trace, args),
        Command::Evidence {
            action: crate::args::EvidenceAction::RotateCursorRoot { store },
            server_config,
            space,
        } => {
            commands::host::About::parse(None, space.as_deref())?.only(
                "evidence rotate-cursor-root",
                commands::host::Takes::Neither,
            )?;
            commands::shared::rotate_cursor_root(&globals, server_config.as_deref(), &store, &trace)
        }
        Command::Evidence { action, space, .. } => {
            commands::host_ops::evidence_command(&globals, space.as_deref(), action, &trace)
        }
        Command::Backup {
            server_config,
            action,
        } => commands::offline_ops::backup_command(
            &globals,
            server_config.as_deref(),
            action,
            &trace,
        ),
        Command::Database {
            server_config,
            action,
        } => commands::offline_ops::database_command(
            &globals,
            server_config.as_deref(),
            action,
            &trace,
        ),
        Command::Migrate {
            server_config,
            action,
        } => commands::offline_ops::migrate_command(
            &globals,
            server_config.as_deref(),
            action,
            &trace,
        ),
        Command::Inspect { timeout } => inspect_command(&globals, timeout, &trace),
        Command::Discover { url, timeout } => {
            commands::discover::discover_command(&globals, &url, timeout, &trace)
        }
        Command::Audit { action } => commands::audit::audit_command(&globals, action, &trace),
        Command::Platform { action } => {
            commands::platform::platform_command(&globals, action, &trace)
        }
        Command::Inventory { action } => {
            commands::inventory::inventory_command(&globals, action, &trace)
        }
        Command::Init { name, language } => workspace_command(
            &globals,
            WorkspaceOp::Init {
                name,
                languages: language,
            },
            &trace,
        ),
        Command::Remote { action } => {
            workspace_command(&globals, WorkspaceOp::Remote(action), &trace)
        }
        Command::Clone {
            reference,
            directory,
            url,
        } => workspace_command(
            &globals,
            WorkspaceOp::Clone {
                reference,
                directory,
                url,
            },
            &trace,
        ),
        Command::Checkout { reference } => {
            workspace_command(&globals, WorkspaceOp::Checkout { reference }, &trace)
        }
        Command::Pull { resolved } => {
            workspace_command(&globals, WorkspaceOp::Pull { resolved }, &trace)
        }
        Command::Refresh => workspace_command(&globals, WorkspaceOp::Refresh, &trace),
        Command::Validate => workspace_command(&globals, WorkspaceOp::Validate, &trace),
        Command::Test {
            path,
            name,
            profile,
            list,
            remote,
            tenant,
            zone,
            ledger,
        } => workspace_command(
            &globals,
            WorkspaceOp::Test {
                paths: path,
                name,
                profile,
                list,
                remote,
                tenant,
                zone,
                ledger,
            },
            &trace,
        ),
        Command::Plan => workspace_command(&globals, WorkspaceOp::Plan, &trace),
        Command::Apply { message } => {
            workspace_command(&globals, WorkspaceOp::Apply { message }, &trace)
        }
        Command::History { limit } => {
            workspace_command(&globals, WorkspaceOp::History { limit }, &trace)
        }
        Command::Status => workspace_command(&globals, WorkspaceOp::Status, &trace),
        Command::Objects { action } => {
            workspace_command(&globals, WorkspaceOp::Objects(action), &trace)
        }
        Command::Verify => workspace_command(&globals, WorkspaceOp::Verify, &trace),
        Command::Check(args) => commands::check::check(&globals, &args),
        Command::Decisions { action } => commands::decisions::decisions(&globals, &action),
        Command::Events { action } => commands::events::events(&globals, &action),
        Command::Zones { tenant, action } => catalog_command(
            &globals,
            CatalogAction::Zones(action),
            tenant.as_deref(),
            &trace,
        ),
        Command::Ledgers { tenant, action } => catalog_command(
            &globals,
            CatalogAction::Ledgers(action),
            tenant.as_deref(),
            &trace,
        ),
        Command::Tenants { action } => {
            catalog_command(&globals, CatalogAction::Tenants(action), None, &trace)
        }
    }
}

/// The command's name, as a refusal quotes it, and the one target class it reaches (TC-1).
fn target_of(command: &Command) -> (&'static str, crate::target::Class) {
    use crate::target::Class;

    match command {
        Command::Version => ("version", Class::Local),
        #[cfg(feature = "cli-bin")]
        Command::Completion { .. } => ("completion", Class::Local),
        Command::Config { .. } => ("config", Class::Local),
        Command::Init { .. } => ("init", Class::Local),
        Command::Refresh => ("refresh", Class::Local),
        Command::Validate => ("validate", Class::Local),
        Command::Plan => ("plan", Class::Local),
        Command::Status => ("status", Class::Local),
        Command::History { .. } => ("history", Class::Local),
        Command::Objects { .. } => ("objects", Class::Local),
        Command::Test { remote, .. } => ("test", if *remote { Class::Data } else { Class::Local }),
        Command::Check(_) => ("check", Class::Data),
        Command::Zones { .. } => ("zones", Class::Control),
        Command::Ledgers { .. } => ("ledgers", Class::Control),
        Command::Tenants { .. } => ("tenants", Class::Control),
        Command::Decisions { .. } => ("decisions", Class::Control),
        Command::Events { .. } => ("events", Class::Control),
        Command::Remote { .. } => ("remote", Class::Control),
        Command::Clone { .. } => ("clone", Class::Control),
        Command::Checkout { .. } => ("checkout", Class::Control),
        Command::Pull { .. } => ("pull", Class::Control),
        Command::Apply { .. } => ("apply", Class::Control),
        Command::Verify => ("verify", Class::Control),
        Command::Inspect { .. } => ("inspect", Class::Planes),
        #[cfg(feature = "volume-restore")]
        Command::Restore { .. } => ("restore", Class::Volume),
        Command::Backup { .. } => ("backup", Class::Volume),
        Command::Gc { .. } => ("gc", Class::Host),
        Command::Reclaim { .. } => ("reclaim", Class::Host),
        Command::Evidence {
            action: crate::args::EvidenceAction::RotateCursorRoot { .. },
            ..
        } => ("evidence", Class::Volume),
        Command::Evidence { .. } => ("evidence", Class::Host),
        Command::Database { .. } => ("database", Class::Volume),
        Command::Migrate { .. } => ("migrate", Class::Volume),
        Command::Discover { .. } => ("discover", Class::Local),
        Command::Audit { .. } => ("audit", Class::Planes),
        Command::Platform { .. } => ("platform", Class::Planes),
        Command::Inventory { .. } => ("inventory", Class::Planes),
        Command::Authority {
            action: crate::args::AuthorityAction::Bootstrap { .. },
        } => ("authority", Class::Volume),
        Command::Authority { .. } => ("authority", Class::Host),
        Command::Host { action, .. } => {
            let class = match action {
                HostAction::Identity {
                    action: IdentityAction::Provision { .. } | IdentityAction::Reset { .. },
                }
                | HostAction::Grants { .. }
                | HostAction::Holds { .. }
                | HostAction::Spaces { .. }
                | HostAction::Audit {
                    action: crate::args::AuditAction::Copy { .. },
                } => Class::Volume,
                HostAction::Identity { .. }
                | HostAction::Members { .. }
                | HostAction::Streams { .. }
                | HostAction::Keys { .. }
                | HostAction::Audit { .. }
                | HostAction::Config { .. }
                | HostAction::Status
                | HostAction::Plans { .. }
                | HostAction::Backup { .. }
                | HostAction::Imports { .. }
                | HostAction::Authority { .. }
                | HostAction::Credential { .. } => Class::Host,
            };
            ("host", class)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(bytes: &[u8]) -> String {
        String::from_utf8_lossy(bytes).into_owned()
    }

    #[test]
    fn a_captured_run_answers_what_the_binary_prints_and_its_status() {
        let captured = run_captured(["permguard", "version"], false);

        assert_eq!(captured.status, EXIT_READY);
        assert!(text(&captured.stdout).contains("permguard"));
        assert!(captured.stderr.is_empty());
    }

    #[test]
    fn a_wrong_command_line_is_a_usage_error_on_the_diagnostics() {
        let captured = run_captured(["permguard", "nosuch"], false);

        assert_eq!(captured.status, EXIT_USAGE);
        assert!(captured.stdout.is_empty());
        assert!(text(&captured.stderr).contains("unrecognized subcommand"));
    }

    #[test]
    fn the_json_output_is_the_contract_in_a_capture_too() {
        let captured = run_captured(["permguard", "-o", "json", "version"], true);
        let answer: serde_json::Value =
            serde_json::from_slice(&captured.stdout).unwrap_or_default();

        assert_eq!(captured.status, EXIT_READY);
        assert_eq!(answer["binary"], "permguard");
    }

    #[test]
    fn a_capture_without_colour_carries_no_escape_and_with_it_carries_some() {
        let plain = run_captured(["permguard", "--help"], false);
        let coloured = run_captured(["permguard", "--help"], true);

        assert_eq!(plain.status, EXIT_READY);
        assert!(!plain.stdout.contains(&0x1b));
        assert!(coloured.stdout.contains(&0x1b));
    }

    #[test]
    fn a_failure_in_a_workspace_is_reported_into_the_capture() {
        let missing = std::env::temp_dir().join("permguard-shell-no-such-workspace");
        let captured = run_captured(
            [
                std::ffi::OsString::from("permguard"),
                "-w".into(),
                missing.into_os_string(),
                "validate".into(),
            ],
            false,
        );

        assert_eq!(captured.status, EXIT_USAGE);
        assert!(text(&captured.stderr).starts_with("error: "));
    }

    /// What the added commands' handlers were given, in the order they ran.
    type Seen = std::rc::Rc<std::cell::RefCell<Vec<String>>>;

    /// What a program's `whoami` answers.
    #[derive(serde::Serialize)]
    struct Person(&'static str);

    impl Report for Person {
        fn render_terminal(&self, out: &mut dyn std::io::Write) -> std::io::Result<()> {
            writeln!(out, "person: {}", self.0)
        }
    }

    #[test]
    fn a_programs_answer_is_written_as_the_clis_own_in_the_format_asked() {
        let seen = Seen::default();
        let terminal = run_program(&["permguard", "whoami"], &seen);
        let json = run_program(&["permguard", "whoami", "-o", "json"], &seen);
        let yaml = run_program(&["permguard", "-o", "yaml", "whoami"], &seen);

        assert_eq!(text(&terminal.stdout), "person: anna\n");
        assert_eq!(text(&json.stdout), "\"anna\"\n");
        assert_eq!(text(&yaml.stdout), "anna\n");
        for run in [&terminal, &json, &yaml] {
            assert_eq!(run.status, EXIT_READY);
            assert!(run.stderr.is_empty());
        }
    }

    /// A program's commands, as the program that adds them would write them: `whoami`, and
    /// `account switch <id>`, which fails for the account `nobody`. Each records what it was given.
    fn program(seen: &Seen) -> Extensions {
        let account = clap::Command::new("account")
            .about("Work with the accounts of the person signed in")
            .subcommand_required(true)
            .subcommand(
                clap::Command::new("switch")
                    .about("Switch to another account")
                    .arg(clap::Arg::new("id").required(true)),
            );
        let whoami_seen = seen.clone();
        let account_seen = seen.clone();

        Extensions::default()
            .command(
                clap::Command::new("whoami").about("Say who is signed in"),
                move |invocation| {
                    whoami_seen.borrow_mut().push("whoami".to_owned());
                    invocation.emit(&Person("anna"))?;
                    Ok(ExitCode::from(EXIT_READY))
                },
            )
            .command(account, move |invocation| {
                let (_, switch) = invocation
                    .matches()
                    .subcommand()
                    .ok_or_else(|| Failure::usage("none"))?;
                let id = switch.get_one::<String>("id").cloned().unwrap_or_default();
                account_seen
                    .borrow_mut()
                    .push(format!("account switch {id}"));
                if id == "nobody" {
                    return Err(Failure::usage("no account `nobody`"));
                }
                Ok(ExitCode::from(EXIT_NOT_READY))
            })
    }

    fn run_program(args: &[&str], seen: &Seen) -> Captured {
        let args = args.iter().map(std::ffi::OsString::from).collect();
        capture(args, false, &program(seen))
    }

    #[test]
    fn the_help_lists_a_programs_commands_beside_the_clis_own() {
        let seen = Seen::default();
        let plain = text(&run_captured(["permguard", "--help"], false).stdout);
        let help = run_program(&["permguard", "--help"], &seen);

        assert_eq!(help.status, EXIT_READY);
        assert!(text(&help.stdout).contains("whoami"));
        assert!(text(&help.stdout).contains("Work with the accounts of the person signed in"));
        assert!(text(&help.stdout).contains("version"));
        assert!(!plain.contains("whoami"));
        assert!(seen.borrow().is_empty());
    }

    #[test]
    fn a_programs_command_answers_help_as_the_clis_own_do() {
        let seen = Seen::default();
        let asked = run_program(&["permguard", "help", "account", "switch"], &seen);
        let flagged = run_program(&["permguard", "account", "switch", "-h"], &seen);

        assert_eq!(asked.status, EXIT_READY);
        assert!(text(&asked.stdout).contains("Usage: permguard account switch"));
        assert!(text(&asked.stdout).contains("<id>"));
        assert_eq!(asked.stdout, flagged.stdout);
        assert!(seen.borrow().is_empty());
    }

    #[test]
    fn a_programs_command_is_run_by_its_handler_with_its_arguments() {
        let seen = Seen::default();
        let switched = run_program(&["permguard", "account", "switch", "acme"], &seen);
        let whoami = run_program(&["permguard", "whoami"], &seen);

        assert_eq!(switched.status, EXIT_NOT_READY);
        assert_eq!(whoami.status, EXIT_READY);
        assert_eq!(*seen.borrow(), ["account switch acme", "whoami"]);
    }

    #[test]
    fn a_programs_refusal_is_reported_as_the_clis_own_in_the_format_asked() {
        let seen = Seen::default();
        let terminal = run_program(&["permguard", "account", "switch", "nobody"], &seen);
        let json = run_program(
            &["permguard", "account", "switch", "nobody", "-o", "json"],
            &seen,
        );
        let document: serde_json::Value = serde_json::from_slice(&json.stderr).unwrap_or_default();

        assert_eq!(terminal.status, EXIT_USAGE);
        assert_eq!(text(&terminal.stderr), "error: no account `nobody`\n");
        assert_eq!(json.status, EXIT_USAGE);
        assert_eq!(document["code"], "usage");
        assert_eq!(document["message"], "no account `nobody`");
    }

    #[test]
    fn a_wrong_line_for_a_programs_command_is_a_usage_error_its_handler_never_sees() {
        let seen = Seen::default();
        let missing = run_program(&["permguard", "account", "switch"], &seen);
        let extra = run_program(&["permguard", "whoami", "--nosuch"], &seen);

        assert_eq!(missing.status, EXIT_USAGE);
        assert_eq!(extra.status, EXIT_USAGE);
        assert!(seen.borrow().is_empty());
    }

    #[test]
    fn the_clis_own_commands_are_unchanged_beside_a_programs() {
        let seen = Seen::default();
        let alone = run_captured(["permguard", "-o", "json", "version"], false);
        let beside = run_program(&["permguard", "-o", "json", "version"], &seen);
        let asked = run_program(&["permguard", "-V", "whoami"], &seen);

        assert_eq!(beside.status, alone.status);
        assert_eq!(beside.stdout, alone.stdout);
        assert_eq!(asked.status, EXIT_READY);
        assert!(text(&asked.stdout).contains("permguard"));
        assert!(seen.borrow().is_empty());
    }

    #[test]
    fn a_name_the_cli_already_answers_to_is_refused_before_anything_runs() {
        let refused = |extensions: Extensions| {
            let args = ["permguard", "version"]
                .map(std::ffi::OsString::from)
                .to_vec();
            capture(args, false, &extensions)
        };
        let ran = std::rc::Rc::new(std::cell::Cell::new(false));
        let handler = {
            let ran = ran.clone();
            move |_: &Invocation<'_>| {
                ran.set(true);
                Ok(ExitCode::from(EXIT_READY))
            }
        };

        for (extensions, name) in [
            (
                Extensions::default().command(clap::Command::new("version"), handler.clone()),
                "version",
            ),
            (
                Extensions::default().command(clap::Command::new("help"), handler.clone()),
                "help",
            ),
            (
                Extensions::default()
                    .command(clap::Command::new("me").alias("zones"), handler.clone()),
                "zones",
            ),
            (
                Extensions::default()
                    .command(clap::Command::new("whoami"), handler.clone())
                    .command(clap::Command::new("whoami"), handler.clone()),
                "whoami",
            ),
        ] {
            let captured = refused(extensions);

            assert_eq!(captured.status, EXIT_SOFTWARE, "{name}");
            assert!(captured.stdout.is_empty(), "{name}");
            assert!(
                text(&captured.stderr).contains(&format!("the command `{name}`")),
                "{name}"
            );
        }
        assert!(!ran.get());
    }

    #[test]
    fn test_a_title_a_program_gives_names_it_in_every_help_and_in_version() {
        const TITLE: &str = "The official Example Command Line Interface";
        let run = |args: &[&str]| {
            let args = args.iter().map(std::ffi::OsString::from).collect();
            capture(args, false, &Extensions::default().title(TITLE))
        };

        for args in [
            &["permguard"][..],
            &["permguard", "--help"],
            &["permguard", "zones", "-h"],
            &["permguard", "version"],
        ] {
            let captured = run(args);
            let said = text(&captured.stdout);

            assert_eq!(captured.status, EXIT_READY, "{args:?}");
            assert!(said.contains(TITLE), "{args:?}: {said}");
            assert!(
                !said.contains(permguard_core::brand::PERMGUARD_CLI_TITLE),
                "{args:?}"
            );
        }
        let community = capture(
            vec!["permguard".into(), "--help".into()],
            false,
            &Extensions::default(),
        );
        assert!(text(&community.stdout).contains(permguard_core::brand::PERMGUARD_CLI_TITLE));
    }

    #[test]
    fn test_a_title_that_is_not_one_line_of_text_is_refused_before_the_line_is_parsed() {
        for (title, said) in [
            ("", "is empty"),
            ("  ", "is empty"),
            ("Example\nCommand Line Interface", "more than one line"),
            ("Example\r", "more than one line"),
        ] {
            let captured = capture(
                vec!["permguard".into(), "version".into()],
                false,
                &Extensions::default().title(title),
            );

            assert_eq!(captured.status, EXIT_SOFTWARE, "{title:?}");
            assert!(captured.stdout.is_empty(), "{title:?}");
            assert!(text(&captured.stderr).contains(said), "{title:?}");
        }
    }

    /// A command rebuilt without a subcommand it does not have is the command it was: the same
    /// help, the same usage and the same settings, for every command of the tree, so a command
    /// a program withholds takes nothing else away.
    #[test]
    fn a_command_rebuilt_without_nothing_is_the_command_it_was() {
        fn same(command: &clap::Command, path: &str) {
            let named: &'static str = Box::leak(command.get_name().to_owned().into_boxed_str());
            let mut rebuilt = args::without(command, named, "\u{0}");
            let mut original = command.clone();
            assert_eq!(
                rebuilt.render_long_help().to_string(),
                original.render_long_help().to_string(),
                "{path}"
            );
            assert_eq!(
                rebuilt.render_usage().to_string(),
                original.render_usage().to_string(),
                "{path}"
            );
            assert_eq!(
                (
                    rebuilt.is_subcommand_required_set(),
                    rebuilt.is_arg_required_else_help_set(),
                    rebuilt.is_args_conflicts_with_subcommands_set(),
                    rebuilt.is_subcommand_negates_reqs_set(),
                    rebuilt.get_display_order(),
                    rebuilt.get_subcommands().count(),
                    rebuilt.get_all_aliases().count(),
                    rebuilt.get_subcommand_value_name().is_some(),
                    rebuilt.get_subcommand_help_heading().is_some(),
                ),
                (
                    original.is_subcommand_required_set(),
                    original.is_arg_required_else_help_set(),
                    original.is_args_conflicts_with_subcommands_set(),
                    original.is_subcommand_negates_reqs_set(),
                    original.get_display_order(),
                    original.get_subcommands().count(),
                    original.get_all_aliases().count(),
                    original.get_subcommand_value_name().is_some(),
                    original.get_subcommand_help_heading().is_some(),
                ),
                "{path}"
            );
            for subcommand in command.get_subcommands() {
                same(subcommand, &format!("{path} {}", subcommand.get_name()));
            }
        }
        let mut tree = args::command();
        tree.build();
        same(&tree, "permguard");
    }

    /// What the Enterprise CLI withholds (`req1-iam-community.md` Extension points for
    /// Enterprise; SEC-057).
    fn enterprise() -> Extensions {
        Extensions::default()
            .withhold("authority identities")
            .withhold("authority identity-sources")
            .withhold("authority permissions")
    }

    /// SEC-057: a withheld command is gone from the help, the completion and the parser, and a
    /// line that names it is answered as one naming no command, with the usage status; every
    /// other command of its parent is as it was.
    #[test]
    fn sec_057_a_withheld_command_is_gone_from_help_completion_and_parsing() {
        let run = |line: &[&str]| {
            capture(
                line.iter().map(std::ffi::OsString::from).collect(),
                false,
                &enterprise(),
            )
        };
        let help = run(&["permguard", "authority", "--help"]);
        assert_eq!(help.status, EXIT_READY);
        let listed: Vec<String> = text(&help.stdout)
            .lines()
            .filter_map(|line| line.split_whitespace().next().map(str::to_owned))
            .collect();
        for gone in ["identities", "identity-sources", "permissions"] {
            assert!(
                !listed.iter().any(|word| word == gone),
                "{gone}: {listed:?}"
            );
        }
        for kept in ["whoami", "token", "tokens", "plans", "bootstrap"] {
            assert!(listed.iter().any(|word| word == kept), "{kept}: {listed:?}");
        }
        for line in [
            &["permguard", "authority", "identities", "list"][..],
            &[
                "permguard",
                "authority",
                "identity-sources",
                "list",
                "--help",
            ],
            &["permguard", "authority", "permissions", "-h"],
            &["permguard", "help", "authority", "identities"],
        ] {
            let refused = run(line);
            assert_eq!(refused.status, EXIT_USAGE, "{line:?}");
            assert!(refused.stdout.is_empty(), "{line:?}");
            assert!(
                text(&refused.stderr).contains("unrecognized subcommand"),
                "{line:?}: {}",
                text(&refused.stderr)
            );
        }
        let json = run(&["permguard", "-o", "json", "authority", "identities", "list"]);
        let document: serde_json::Value = serde_json::from_slice(&json.stderr).unwrap_or_default();
        assert_eq!(document["code"], "usage", "{document}");
        let kept = run(&["permguard", "authority", "whoami", "--help"]);
        assert_eq!(kept.status, EXIT_READY);
        let tree = enterprise().tree();
        assert!(at(&tree, &["authority", "identities"]).is_none());
        assert!(at(&tree, &["authority", "whoami"]).is_some());
        assert!(at(&args::command(), &["authority", "identities"]).is_some());
    }

    /// SEC-057: the shell completion a program's CLI writes names no withheld command.
    #[cfg(feature = "cli-bin")]
    #[test]
    fn sec_057_the_completion_names_no_withheld_command() {
        for shell in [clap_complete::Shell::Bash, clap_complete::Shell::Zsh] {
            let mut script = Vec::new();
            clap_complete::generate(shell, &mut enterprise().tree(), "permguard", &mut script);
            let script = text(&script);
            assert!(!script.contains("identity-sources"), "{shell}");
            assert!(script.contains("whoami"), "{shell}");
            let mut community = Vec::new();
            clap_complete::generate(shell, &mut args::command(), "permguard", &mut community);
            assert!(text(&community).contains("identity-sources"), "{shell}");
        }
    }

    /// A program's command in place of the CLI's keeps its path and its place in the help, and is
    /// run by the program with its own matches, the CLI's never; the commands beside it are the
    /// CLI's.
    #[test]
    fn a_replaced_command_keeps_its_path_and_runs_the_programs_handler() {
        let seen = Seen::default();
        let ran = seen.clone();
        let extensions = Extensions::default().replace(
            "authority whoami",
            clap::Command::new("whoami")
                .about("Say who is signed in, from the program's own directory")
                .arg(clap::Arg::new("account").long("account")),
            move |invocation| {
                let account = invocation
                    .matches()
                    .get_one::<String>("account")
                    .cloned()
                    .unwrap_or_default();
                ran.borrow_mut().push(format!("whoami {account}"));
                invocation.emit(&Person("anna"))?;
                Ok(ExitCode::from(EXIT_READY))
            },
        );
        let run = |line: &[&str]| {
            capture(
                line.iter().map(std::ffi::OsString::from).collect(),
                false,
                &extensions,
            )
        };
        let answered = run(&["permguard", "authority", "whoami", "--account", "acme"]);
        assert_eq!(answered.status, EXIT_READY, "{}", text(&answered.stderr));
        assert_eq!(text(&answered.stdout), "person: anna\n");
        assert_eq!(*seen.borrow(), ["whoami acme"]);
        let help = text(&run(&["permguard", "authority", "--help"]).stdout);
        assert!(help.contains("from the program's own directory"), "{help}");
        let asked = run(&["permguard", "help", "authority", "whoami"]);
        assert!(text(&asked.stdout).contains("--account"));
        // The CLI's own flag of the command it replaced is no flag of the program's.
        let theirs = run(&["permguard", "authority", "whoami", "--resource", "x"]);
        assert_eq!(theirs.status, EXIT_USAGE);
        assert_eq!(seen.borrow().len(), 1);
    }

    /// SEC-057: a path the CLI does not have, one named twice or inside another, or a command put
    /// at a path under another name, stops the program before the line is parsed, with `70`, as a
    /// name taken twice does; nothing runs.
    #[test]
    fn sec_057_a_path_the_cli_does_not_have_stops_the_program_with_70() {
        let handler = |_: &Invocation<'_>| Ok(ExitCode::from(EXIT_READY));
        for (extensions, said) in [
            (
                Extensions::default().withhold("authority accounts"),
                "`authority accounts`, which this program withholds, is not a command of the CLI",
            ),
            (
                Extensions::default().withhold(""),
                "``, which this program withholds, is not a command of the CLI",
            ),
            (
                Extensions::default().replace(
                    "tenants create",
                    clap::Command::new("create"),
                    handler,
                ),
                "`tenants create`, which this program replaces, is not a command of the CLI",
            ),
            (
                Extensions::default()
                    .withhold("authority identities")
                    .withhold("authority identities"),
                "is named beside `authority identities`",
            ),
            (
                Extensions::default().withhold("authority").replace(
                    "authority whoami",
                    clap::Command::new("whoami"),
                    handler,
                ),
                "is named beside `authority`",
            ),
            (
                Extensions::default().replace(
                    "authority whoami",
                    clap::Command::new("me"),
                    handler,
                ),
                "is named `me`: it keeps the path's name, `whoami`",
            ),
        ] {
            let captured = capture(
                vec!["permguard".into(), "version".into()],
                false,
                &extensions,
            );
            assert_eq!(captured.status, EXIT_SOFTWARE, "{said}");
            assert!(captured.stdout.is_empty(), "{said}");
            assert!(
                text(&captured.stderr).contains(said),
                "{said}: {}",
                text(&captured.stderr)
            );
        }
    }

    #[test]
    fn runtime_disable_commands_hides_top_level_and_subcommands() {
        let extensions =
            Extensions::default().withhold_lists(None, Some("host,authority identities,unknown"));
        let help = capture(
            vec!["permguard".into(), "--help".into()],
            false,
            &extensions,
        );
        assert_eq!(help.status, 0);
        let help_text = text(&help.stdout);
        assert!(
            !help_text.contains("\n  host "),
            "host must be hidden:\n{help_text}"
        );
        assert!(
            help_text.contains("zones"),
            "zones must remain:\n{help_text}"
        );

        let refused_top = capture(vec!["permguard".into(), "host".into()], false, &extensions);
        assert_eq!(refused_top.status, EXIT_USAGE);

        let refused_sub = capture(
            vec!["permguard".into(), "authority".into(), "identities".into()],
            false,
            &extensions,
        );
        assert_eq!(refused_sub.status, EXIT_USAGE);
    }

    #[test]
    fn runtime_enable_commands_keeps_only_allowlist_plus_help_and_version() {
        let extensions = Extensions::default().withhold_lists(Some("zones,ledgers,check"), None);
        let help = capture(
            vec!["permguard".into(), "--help".into()],
            false,
            &extensions,
        );
        assert_eq!(help.status, 0);
        let help_text = text(&help.stdout);
        assert!(help_text.contains("zones"));
        assert!(help_text.contains("ledgers"));
        assert!(help_text.contains("check"));
        assert!(help_text.contains("version"));
        assert!(!help_text.contains("\n  host "));
        assert!(!help_text.contains("\n  config "));

        let refused = capture(
            vec!["permguard".into(), "config".into()],
            false,
            &extensions,
        );
        assert_eq!(refused.status, EXIT_USAGE);

        let version = capture(
            vec!["permguard".into(), "version".into()],
            false,
            &extensions,
        );
        assert_eq!(version.status, 0);
    }

    /// A path is withheld at any depth and under any command, the program's or the run's: no
    /// command of the tree is out of reach because of its parent's name.
    #[test]
    fn a_path_is_withheld_at_any_depth_under_any_command() {
        let deep = [
            "gc objects",
            "restore reconcile",
            "host members grants",
            "tenants fence",
        ];
        let tree = args::declared();
        for path in deep {
            assert!(
                at(&tree, &words(path)).is_some(),
                "`{path}` is a command of the CLI"
            );
        }
        let built_in = deep
            .into_iter()
            .fold(Extensions::default(), Extensions::withhold);
        let at_run_time = Extensions::default().withhold_lists(None, Some(&deep.join(",")));
        for extensions in [&built_in, &at_run_time] {
            for path in deep {
                let path_words = words(path);
                assert!(
                    at(&extensions.tree(), &path_words).is_none(),
                    "`{path}` is withheld"
                );
                let mut argv: Vec<std::ffi::OsString> = vec!["permguard".into()];
                argv.extend(path_words.iter().map(Into::into));
                argv.push("--help".into());
                let refused = capture(argv, false, extensions);
                assert_eq!(refused.status, EXIT_USAGE, "`{path} --help` is refused");
            }
            for kept in ["gc tenant", "host members", "tenants"] {
                assert!(
                    at(&extensions.tree(), &words(kept)).is_some(),
                    "`{kept}` is kept"
                );
            }
        }
    }

    #[test]
    fn runtime_enable_and_disable_compose() {
        let extensions =
            Extensions::default().withhold_lists(Some("zones,ledgers"), Some("ledgers"));
        let refused = capture(
            vec!["permguard".into(), "ledgers".into()],
            false,
            &extensions,
        );
        assert_eq!(refused.status, EXIT_USAGE);

        let help = capture(
            vec!["permguard".into(), "--help".into()],
            false,
            &extensions,
        );
        assert_eq!(help.status, 0);
        let help_text = text(&help.stdout);
        assert!(help_text.contains("zones"));
        assert!(!help_text.contains("\n  ledgers "));
    }
}
