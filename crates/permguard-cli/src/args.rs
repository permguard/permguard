// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The command line, as clap parses it: the globals every command shares,
//! the command tree, and the sub-actions of each family.
//!
//! Shape only — no behaviour. What a command *does* lives in `commands/`,
//! which is what keeps this file readable as the CLI's contract with the
//! people who type into it.

use std::path::PathBuf;

use clap::{Args, CommandFactory, Parser, Subcommand};

use crate::output::OutputFormat;

/// The heading the flags that apply to every command are listed under.
///
/// Their own block, rather than mixed into each command's: clap appends a global flag wherever it
/// is inherited, which interleaves `--tls-ca-file` with `--follow` in an order nobody chose and
/// which comes out different per command. The heading is what makes every help read the same way —
/// the command's own flags, then the ones that are the same everywhere.
const GLOBAL_HEADING: &str = "Global options";

/// A display order past anything the tree declares, so that `-h` closes every help.
const HELP_LAST: usize = 1000;

/// The tenant a `--tenant` left out names: the installation's own (`req1-iam-community.md` CLI).
pub const PLATFORM: &str = "platform";

/// The types of a principal, and of a source of `platform`, a `--type` takes: what the identity's
/// record carries, never a tenant.
const TYPES: [&str; 2] = ["administration", "application"];

/// A commit message, which has to say something.
///
/// `-m ""` used to be accepted and stored: a commit whose history line is blank. Git refuses the
/// same thing, for the same reason — the message is what the history is for.
fn commit_message(text: &str) -> Result<String, String> {
    if text.trim().is_empty() {
        return Err("a commit message says what changed: it cannot be empty".to_owned());
    }

    Ok(text.to_owned())
}

/// A count that has to be at least one: a page of nothing, a history of no commits.
///
/// Zero used to pass and mean something else downstream — the server's default page size, in the
/// case of `--limit` — which is a surprise, not a page of zero.
/// A producer or instance id as the event store names it: a UUID, the spelling a Host batch uses,
/// taken as the 32 lowercase hex digits a record carries, so either spelling reads the same stream
/// (BUG-0112). Anything else is passed as written, for the store to answer.
fn stream_id(value: &str) -> Result<String, String> {
    let bytes = value.as_bytes();
    let hyphenated = bytes.len() == 36
        && [8, 13, 18, 23].iter().all(|&at| bytes[at] == b'-')
        && value.chars().filter(|&character| character != '-').count() == 32
        && value
            .chars()
            .all(|character| character == '-' || character.is_ascii_hexdigit());
    Ok(if hyphenated {
        value.replace('-', "").to_ascii_lowercase()
    } else {
        value.to_owned()
    })
}

/// A duration as the configuration writes one, `30s`, `15m`, `2h`, `1d`, or a number of seconds.
fn duration(text: &str) -> Result<std::time::Duration, String> {
    permguard_core::config::parse_duration(text).map_err(|error| error.to_string())
}

fn positive_count(text: &str) -> Result<usize, String> {
    match text.trim().parse::<usize>() {
        Ok(0) => Err("must be at least 1".to_owned()),
        Ok(count) => Ok(count),
        Err(_) => Err(format!("`{text}` is not a whole number")),
    }
}

/// An RFC 3339 instant, normalised to the UTC form every record carries.
///
/// Checked here rather than compared as typed: a `--since` is compared as text against each
/// record's `at`, which is correct only when both are in the same canonical form. Unchecked,
/// `--since ""` matched everything, `--since not-a-date` matched nothing, and an epoch second —
/// which is what this CLI used to print elsewhere — was quietly ignored. Every one exited 0.
fn rfc3339_instant(text: &str) -> Result<String, String> {
    permguard_core::time::from_rfc3339(text)
        .map(permguard_core::time::to_rfc3339)
        .ok_or_else(|| {
            format!("`{text}` is not an RFC 3339 timestamp — write one like 2026-08-01T00:00:00Z")
        })
}

/// The command tree, with one help instead of two.
///
/// clap answers `-h` with a summary and `--help` with an expanded form, so the
/// same question asked two ways gets two different answers — and the short one
/// says "see more with '--help'", which tells a user that what they just read
/// was abridged. A CLI's help is a contract, and a contract with an abridged
/// edition is two contracts. Both spell the same help, on every command in the
/// tree, and the flag says so: "Print help".
pub fn command() -> clap::Command {
    command_with(|tree| tree)
}

/// The commands this CLI declares, as a program names a path among them: no help, no command of
/// a program.
pub fn declared() -> clap::Command {
    Cli::command()
}

/// The command tree as a program shapes it, its own commands added, a command withheld or
/// replaced, then given the same help as the rest: the caller has checked every path it names.
pub fn command_with(shape: impl FnOnce(clap::Command) -> clap::Command) -> clap::Command {
    // The program is `permguard` on every platform: clap otherwise names it after `argv[0]`,
    // `permguard.exe` on Windows, in some help and not in the rest.
    one_help(shape(Cli::command().bin_name("permguard")))
}

/// `command`, named `named`, without its subcommand `child`, every other part of it kept: clap
/// adds a subcommand and never takes one away, so the command is built again, its texts,
/// arguments, groups and the settings this CLI's commands use as they were, and every other
/// subcommand in its order. A command withheld is so gone from the help, the completion and the
/// parser alike, as if never declared.
pub fn without(command: &clap::Command, named: &str, child: &str) -> clap::Command {
    let mut rebuilt = clap::Command::new(named.to_owned())
        .hide(command.is_hide_set())
        .subcommand_required(command.is_subcommand_required_set())
        .arg_required_else_help(command.is_arg_required_else_help_set())
        .args_conflicts_with_subcommands(command.is_args_conflicts_with_subcommands_set())
        .subcommand_negates_reqs(command.is_subcommand_negates_reqs_set())
        .subcommand_precedence_over_arg(command.is_subcommand_precedence_over_arg_set())
        .allow_external_subcommands(command.is_allow_external_subcommands_set())
        .disable_help_flag(command.is_disable_help_flag_set())
        .disable_help_subcommand(command.is_disable_help_subcommand_set())
        .disable_version_flag(command.is_disable_version_flag_set())
        .propagate_version(command.is_propagate_version_set())
        .flatten_help(command.is_flatten_help_set())
        .next_line_help(command.is_next_line_help_set())
        .color(command.get_color())
        .styles(command.get_styles().clone())
        .display_order(command.get_display_order())
        .args(command.get_arguments().cloned())
        .groups(command.get_groups().cloned())
        .subcommands(
            command
                .get_subcommands()
                .filter(|subcommand| subcommand.get_name() != child)
                .cloned(),
        );
    if let Some(text) = command.get_about() {
        rebuilt = rebuilt.about(text.clone());
    }
    if let Some(text) = command.get_long_about() {
        rebuilt = rebuilt.long_about(text.clone());
    }
    if let Some(text) = command.get_before_help() {
        rebuilt = rebuilt.before_help(text.clone());
    }
    if let Some(text) = command.get_before_long_help() {
        rebuilt = rebuilt.before_long_help(text.clone());
    }
    if let Some(text) = command.get_after_help() {
        rebuilt = rebuilt.after_help(text.clone());
    }
    if let Some(text) = command.get_after_long_help() {
        rebuilt = rebuilt.after_long_help(text.clone());
    }
    if let Some(text) = command.get_overridden_usage() {
        rebuilt = rebuilt.override_usage(text.clone());
    }
    if let Some(name) = command.get_bin_name() {
        rebuilt = rebuilt.bin_name(name.to_owned());
    }
    if let Some(name) = command.get_display_name() {
        rebuilt = rebuilt.display_name(name.to_owned());
    }
    rebuilt
}

/// `-h` and `--help` print the same help — the compact one, with the banner
/// above it — here and in every subcommand below.
///
/// Compact rather than expanded because the expanded form puts every argument's
/// description on its own line below the flag, which turns one screenful into
/// several and buries the command list a reader is scanning. Nothing is lost:
/// the compact form still carries the defaults, the possible values and the
/// `[env: …]` names. Only the second paragraph of a doc comment is left out, and
/// that is rationale for whoever reads the source, not an answer somebody at a
/// terminal is looking for.
///
/// The banner is on every command rather than only the root because every help
/// is a place somebody arrives at cold, and `permguard init -h` is as likely to
/// be the first thing a person sees as `permguard --help` is. It costs nothing
/// elsewhere: help is the one output that carries no data, so unlike a report
/// there is no `-o json` for the decoration to corrupt.
///
/// The help flag is declared rather than mutated: clap generates its own only
/// while building, and reaching for it before that is a panic. Declaring it
/// means turning clap's off, which is what `disable_help_flag` is for.
///
/// The same goes for the `help` subcommand, the third spelling of the question:
/// clap's own answers it with the expanded form, and answers it from inside the
/// parser, where there is nothing left to intervene on. It is turned off and
/// replaced by a stand-in that parses but does nothing, so that `help_request`
/// can read it back out of the matches and `main` can print the one help.
fn one_help(command: clap::Command) -> clap::Command {
    let subcommands: Vec<String> = command
        .get_subcommands()
        .map(|subcommand| subcommand.get_name().to_owned())
        .collect();
    let has_subcommands = !subcommands.is_empty();

    let mut command = command
        .before_help(crate::banner::banner())
        .before_long_help(crate::banner::banner())
        .disable_help_flag(true)
        .disable_help_subcommand(true)
        .arg(
            clap::Arg::new("help")
                .short('h')
                .long("help")
                .action(clap::ArgAction::HelpShort)
                .help("Print help")
                .help_heading(GLOBAL_HEADING)
                // Last, always. Without an order of its own it takes the one its insertion index
                // gives it, which is a count of the command's own arguments — so it lands in a
                // different place in every command's help, which is the thing being fixed.
                .display_order(HELP_LAST),
        )
        // One dialect for the environment, everywhere: `[env: NAME]`. clap's own rendering appends
        // the variable's current value, which the two endpoints — read by `settings` rather than by
        // clap, so that `config show` can still say where a value came from — cannot produce, and
        // which would put a machine's TLS paths into the output of `--help`.
        .mut_args(|arg| arg.hide_env_values(true));

    // clap builds a help flag per command, so the whole tree has to be walked:
    // consistency that stops at the first level is the inconsistency again.
    for name in subcommands {
        command = command.mut_subcommand(name, one_help);
    }

    // Only where clap would have put one, so that `permguard version help` stays
    // the usage error it always was.
    if has_subcommands {
        command = command.subcommand(one_help(help_subcommand()));
    }

    command
}

/// The stand-in for clap's `help` subcommand: the same name, the same summary,
/// the same trailing list of command names, and no behaviour of its own.
fn help_subcommand() -> clap::Command {
    clap::Command::new("help")
        .about("Print this message or the help of the given subcommand(s)")
        .arg(
            clap::Arg::new("command")
                .value_name("COMMAND")
                .num_args(0..)
                .help("The command to describe, and its own subcommand"),
        )
}

/// The path of command names a `help` invocation asks about, when the invocation
/// is one — empty for a bare `permguard help`.
///
/// Read off the matches rather than off the derived `Command`, because the
/// stand-in lives in the clap tree and has no variant there: reaching it means
/// the question was help, and it is answered before anything is derived.
pub fn help_request(matches: &clap::ArgMatches) -> Option<Vec<String>> {
    let mut path = Vec::new();
    let mut current = matches;

    loop {
        let (name, inner) = current.subcommand()?;

        if name == "help" {
            path.extend(
                inner
                    .get_many::<String>("command")
                    .into_iter()
                    .flatten()
                    .cloned(),
            );

            return Some(path);
        }

        path.push(name.to_owned());
        current = inner;
    }
}

#[derive(Debug, Parser)]
#[command(
    name = "permguard",
    // The banner is not here: `one_help` puts it on this command and on every one below it,
    // from a single place, so the root cannot end up wearing a different one.
    about = "Permguard command-line interface",
    // Spelled out because clap hands a flattened struct's doc comment to whichever of the two the
    // command has not set, and `Globals` explains itself to a reader of the source, not to somebody
    // asking what `permguard` is.
    long_about = "Permguard command-line interface"
)]
pub struct Cli {
    #[command(flatten)]
    pub globals: Globals,

    /// Report this CLI's version and the build it came from.
    ///
    /// The same answer `permguard version` gives, in whichever format was asked for — one
    /// question, one answer, however it is spelled. `-V` rather than `-v`, which is `--verbose`.
    #[arg(short = 'V', long, help_heading = GLOBAL_HEADING)]
    pub version: bool,

    /// Optional so that `--version` can be asked without naming a command — and so that a bare
    /// `permguard` is a question rather than a mistake: it is answered with the help, on stdout,
    /// and a zero status. Nothing was typed wrong.
    #[command(subcommand)]
    pub command: Option<Command>,
}

/// What applies to every command.
///
/// The endpoints and the TLS material are here rather than on `inspect` because they describe *which
/// Permguard* is being talked to, which every command that talks to one needs, and because an
/// operator should not have to learn where a flag lives per command.
#[derive(Debug, Clone, Args)]
#[command(next_help_heading = GLOBAL_HEADING)]
pub struct Globals {
    /// Output format.
    #[arg(short, long, value_enum, default_value_t = OutputFormat::Terminal, global = true)]
    pub output: OutputFormat,

    /// Narrate what is being done, on stderr.
    #[arg(short, long, global = true)]
    pub verbose: bool,

    /// Directory relative paths are resolved against.
    #[arg(short, long, global = true, default_value = ".", value_name = "DIR")]
    pub workdir: PathBuf,

    /// Configuration file to read and write, instead of ~/.permguard/cli/config.yml.
    #[arg(long, global = true, env = "PERMGUARD_CONFIG", value_name = "FILE")]
    pub config: Option<String>,

    // Not clap's `env`: `config show` reports which of flag, environment and file a value came
    // from, and a value clap resolved would arrive indistinguishable from a flag. `settings` reads
    // the variable itself — so the help has to say so by hand, in the same `[env: NAME]` that
    // `one_help` makes clap render for the variables clap does read.
    /// The Control Plane a command talks to, by identifier: its token's resource, proved by the
    /// Plane; required, no default [env: PERMGUARD_CONTROL_PLANE]
    #[arg(long, global = true, value_name = "IDENTIFIER")]
    pub control_plane: Option<String>,

    /// Where the Control Plane is reached, overriding the address its identifier resolves to
    /// [env: PERMGUARD_CONTROL_PLANE_ENDPOINT]
    #[arg(long, global = true, value_name = "URL")]
    pub control_endpoint: Option<String>,

    /// The Data Plane a command talks to, by identifier: its token's resource, proved by the
    /// Plane; required, no default [env: PERMGUARD_DATA_PLANE]
    #[arg(long, global = true, value_name = "IDENTIFIER")]
    pub data_plane: Option<String>,

    /// Where the Data Plane is reached, overriding the address its identifier resolves to
    /// [env: PERMGUARD_DATA_PLANE_ENDPOINT]
    #[arg(long, global = true, value_name = "URL")]
    pub data_endpoint: Option<String>,

    /// The SPIFFE Workload API whose X.509-SVID is the credential, used only when named
    /// [env: PERMGUARD_CREDENTIAL_SPIFFE_SOCKET]
    #[arg(long, global = true, value_name = "SOCKET")]
    pub credential_spiffe_socket: Option<String>,

    /// The SPIFFE ID of the SVID taken, when the socket gives more than one
    /// [env: PERMGUARD_CREDENTIAL_SPIFFE_ID]
    #[arg(long, global = true, value_name = "SPIFFE_ID")]
    pub credential_spiffe_id: Option<String>,

    /// A file holding one JWT of an `oidc` Identity Source, the credential: read again for every
    /// token, presented at the token endpoint with a DPoP proof; TLS listeners only
    /// [env: PERMGUARD_CREDENTIAL_JWT_FILE]
    #[arg(long, global = true, value_name = "FILE")]
    pub credential_jwt_file: Option<PathBuf>,

    /// The certificate of the CA that certifies the Platform Plane and the Authority Plane:
    /// both are proved under it, and a workspace remote's proof is checked from it
    /// [env: PERMGUARD_PLATFORM_ANCHOR]
    #[arg(long, global = true, value_name = "FILE")]
    pub platform_anchor: Option<std::path::PathBuf>,

    /// The Platform Plane's identifier, `…/platform-plane`: what proves itself at its address, and
    /// what its address is resolved from when no endpoint is given [env: PERMGUARD_PLATFORM]
    #[arg(long, global = true, value_name = "IDENTIFIER")]
    pub platform: Option<String>,

    /// Where the Platform Plane is reached, which names the Authority Plane the client's tokens
    /// are asked of [env: PERMGUARD_PLATFORM_ENDPOINT]
    #[arg(long, global = true, value_name = "URL")]
    pub platform_endpoint: Option<String>,

    /// Where the Host's Operations API is reached (`admin`, `5444`), for the `host` commands; a
    /// member reaches a coordinator at its Peer API instead [env: PERMGUARD_HOST_ENDPOINT]
    #[arg(long, global = true, value_name = "URL")]
    pub host_endpoint: Option<String>,

    /// A Server Host's volume (its `working_dir`), for the offline commands: the server stopped.
    #[arg(long, global = true, value_name = "DIR")]
    pub volume: Option<PathBuf>,

    /// A file holding a token given, never renewed, readable by its owner only, sent over verified
    /// TLS only with the key it is bound to: `--token-key-file`, or the certificate
    /// `--credential-cert` names [env: PERMGUARD_TOKEN_FILE]
    #[arg(long, global = true, value_name = "FILE")]
    pub token_file: Option<PathBuf>,

    /// The private key of a token given's `cnf.jkt`, PKCS#8 or PKCS#1, readable by its owner only:
    /// its proofs go with the token [env: PERMGUARD_TOKEN_KEY_FILE]
    #[arg(long, global = true, value_name = "FILE")]
    pub token_key_file: Option<PathBuf>,

    /// The Host identity to pin on a first contact with a remote that has none, as `permguard host
    /// identity provision` printed its fingerprint: what a run without a terminal names to pin.
    #[arg(long, global = true, value_name = "FINGERPRINT")]
    pub accept_identity: Option<String>,

    /// The authority the Authority Plane's certificate is checked against, when it is not the
    /// planes' [env: PERMGUARD_AUTHORITY_TLS_CA_FILE]
    #[arg(long, global = true, value_name = "FILE")]
    pub authority_tls_ca_file: Option<PathBuf>,

    /// The name the Authority Plane's certificate is checked against, when it is not the
    /// endpoint's host: `--tls-server-name` names the planes' and the Host's, never the Authority
    /// Plane's [env: PERMGUARD_AUTHORITY_TLS_SERVER_NAME]
    #[arg(long, global = true, value_name = "NAME")]
    pub authority_tls_server_name: Option<String>,

    /// Certificate authority the endpoint's certificate is checked against (PEM).
    #[arg(
        long,
        global = true,
        env = "PERMGUARD_TLS_CA_FILE",
        value_name = "FILE"
    )]
    pub tls_ca_file: Option<PathBuf>,

    /// The credential's certificate: shown to an endpoint that asks for one — mutual TLS — and
    /// the credential tokens are asked with (PEM).
    #[arg(
        long,
        global = true,
        env = "PERMGUARD_CREDENTIAL_CERT",
        value_name = "FILE"
    )]
    pub credential_cert: Option<PathBuf>,

    /// The intermediate certificates sent after the credential's certificate (PEM).
    #[arg(
        long,
        global = true,
        env = "PERMGUARD_CREDENTIAL_CHAIN",
        value_name = "FILE"
    )]
    pub credential_chain: Option<PathBuf>,

    /// The credential's private key (PEM).
    #[arg(
        long,
        global = true,
        env = "PERMGUARD_CREDENTIAL_KEY",
        value_name = "FILE"
    )]
    pub credential_key: Option<PathBuf>,

    // Neither of the two below is read by clap from the environment: a variable is read where TLS
    // is, so a malformed one fails the commands that use it, naming the variable, rather than every
    // command naming a flag nobody typed (BUG-0240, BUG-0293).
    /// Name to check the endpoint's certificate against, when it is not the endpoint's host: the
    /// planes' and the Host's endpoints; the Authority Plane's is `--authority-tls-server-name`
    /// [env: PERMGUARD_TLS_SERVER_NAME]
    #[arg(long, global = true, value_name = "NAME")]
    pub tls_server_name: Option<String>,

    /// Accept any server certificate. Insecure, and for development only
    /// [env: PERMGUARD_TLS_SKIP_VERIFY]
    #[arg(long, global = true)]
    pub tls_skip_verify: bool,
}

// One value of this enum exists per process, parsed once and consumed once: the size spread
// between `Version` and the query-carrying commands costs nothing worth boxing a clap tree for.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Report this CLI's version and the build it came from.
    #[command(after_help = "Examples:\n  permguard version\n  permguard version -o json")]
    Version,
    /// Manage zones — the isolation boundary everything else lives inside.
    Zones {
        /// The tenant of the zones: `platform` when left out, or an Account ID. On `list`, keeps
        /// that tenant's zones.
        #[arg(long, global = true, value_name = "TENANT")]
        tenant: Option<String>,
        #[command(subcommand)]
        action: ZonesAction,
    },
    /// Manage ledgers — the named containers inside a zone.
    Ledgers {
        /// The tenant of the zone `--zone` names: `platform` when left out, or an Account ID.
        #[arg(long, global = true, value_name = "TENANT")]
        tenant: Option<String>,
        #[command(subcommand)]
        action: LedgersAction,
    },
    /// Fence a tenant on the Control Plane, and read its fence (`tenants fence`).
    Tenants {
        #[command(subcommand)]
        action: TenantsAction,
    },
    /// Read and write the CLI's own configuration.
    Config {
        #[command(subcommand)]
        action: ConfigAction,
    },
    /// Work on a Server Host: its identity, keys, members, audit, streams and plans, and offline its
    /// volume.
    Host {
        /// The server's configuration file, read with the environment as the server reads them:
        /// where the volume's keys are kept and how they are opened. Without it they are the
        /// `development` custody's plaintext files.
        #[arg(long, global = true, value_name = "FILE")]
        server_config: Option<PathBuf>,
        /// The Host a call through the Operations API is about, by its identifier,
        /// `…/host/<host_id>`: its token's resource, for what is the Host's own (its identity,
        /// keys, configuration, status, plans, backups, credentials, its trust of the Authority
        /// Plane, the coordinators it follows, `members control`, the memberships it holds as
        /// their member, `members list`, `pending`, `get`, `sync`, `sessions`, `verify` and
        /// `revoke`, and what it imports).
        #[arg(long, global = true, value_name = "IDENTIFIER")]
        host: Option<String>,
        /// The space a call through the Operations API is about, by its Plane's identifier: its
        /// token's resource, for its memberships and grants (the coordinator's space), its streams,
        /// its audit trails, its imports and its key sets; for `members control replace`, beside
        /// --host, the space whose coordinator is replaced; for `host spaces remove`, the space
        /// removed, by its plane id.
        #[arg(long, global = true, value_name = "SPACE")]
        space: Option<String>,
        #[command(subcommand)]
        action: HostAction,
    },
    /// The Authority Plane: its Identity Sources, identities and permissions, tokens and plans.
    ///
    /// The permission catalogue is read-only; `bootstrap`, where the build has it, applies the
    /// bootstrap bundle offline.
    Authority {
        #[command(subcommand)]
        action: AuthorityAction,
    },
    /// Restore a Server Host's volume from a snapshot, offline, or its database and bucket.
    ///
    /// The server is stopped and the previous owner fenced with `volume claim`, or on
    /// `postgresql-s3` by the Host's lease the plan takes; what was restored is scanned, then the
    /// mode's identity transition runs.
    #[cfg(feature = "volume-restore")]
    Restore {
        /// The server's configuration file, read with the environment as the server reads them:
        /// where the volume's keys are kept and how they are opened, or the database and the
        /// bucket restored on `postgresql-s3`.
        #[arg(long, global = true, value_name = "FILE")]
        server_config: Option<PathBuf>,
        #[command(subcommand)]
        action: RestoreAction,
    },
    /// Verify a snapshot against its signed manifest, offline.
    ///
    /// Every file the manifest's inventory binds is checked, or every row and object of a
    /// database and a bucket restored on `postgresql-s3`, under the keys bundle exported from the
    /// Host and its identity pin.
    Backup {
        /// The server's configuration file, read with the environment as the server reads them:
        /// on `postgresql-s3`, the database and the bucket restored from the snapshot.
        #[arg(long, global = true, value_name = "FILE")]
        server_config: Option<PathBuf>,
        #[command(subcommand)]
        action: BackupVerifyAction,
    },
    /// Move a stopped server's volume into the `postgresql-s3` backend, offline.
    Migrate {
        /// The server's configuration file, read with the environment as the server reads them:
        /// the database and the bucket the volume is imported into.
        #[arg(long, global = true, value_name = "FILE")]
        server_config: Option<PathBuf>,
        #[command(subcommand)]
        action: MigrateAction,
    },
    /// The `postgresql-s3` backend's tables against this build's versions, offline.
    ///
    /// Each owner of the database's schema, the Host and every Plane, keeps its own tables and its
    /// own versions. A start under the `development` profile brings them to this build's; above it
    /// a start refuses tables behind, and an operator runs `database migrate`.
    Database {
        /// The server's configuration file, read with the environment as the server reads them:
        /// the database and the schema whose tables are read or migrated.
        #[arg(long, global = true, value_name = "FILE")]
        server_config: Option<PathBuf>,
        #[command(subcommand)]
        action: DatabaseAction,
    },
    /// Read a ledger's evidence as the Host keeps it.
    ///
    /// The retained prefix anchors of its decision and event streams, through the Operations API.
    Evidence {
        /// The server's configuration file, for what is done offline on the `postgresql-s3`
        /// backend: where the database is, and how it is reached.
        #[arg(long, global = true, value_name = "FILE")]
        server_config: Option<PathBuf>,
        /// The space whose streams carry the evidence, by its Plane's identifier: the token's
        /// resource at the Host's Operations API.
        #[arg(long, global = true, value_name = "IDENTIFIER")]
        space: Option<String>,
        #[command(subcommand)]
        action: EvidenceAction,
    },
    /// Run garbage collection on demand: planned, then run from the plan.
    ///
    /// Planned, then run from the plan, through the Operations API; each run prints what it
    /// removed, what it kept and why, and its receipt.
    Gc {
        /// The Control Plane's space collected, by its identifier: the token's resource at the
        /// Host's Operations API.
        #[arg(long, global = true, value_name = "IDENTIFIER")]
        space: Option<String>,
        #[command(subcommand)]
        action: GcAction,
    },
    /// Reclaim the storage of data plane replicas removed from a group, once each is drained.
    ///
    /// A replica's storage is deleted only after a drain proves that every record it held reached
    /// the coordinator. The controller runs on Kubernetes: the retained volume claims above the
    /// replica count, each drained by a Job made from a template.
    Reclaim {
        /// The coordinator's space, the Control Plane the group follows, by its identifier: the
        /// token's resource at the Host's Operations API, whose side holds the memberships and
        /// the frontier read.
        #[arg(long, global = true, value_name = "IDENTIFIER")]
        space: Option<String>,
        #[command(subcommand)]
        action: ReclaimAction,
    },
    /// Print shell completions.
    #[command(
        after_help = "Add them to your shell's config to complete commands and flags. The official binary's: a program that embeds the library has no shell to complete in."
    )]
    #[cfg(feature = "cli-bin")]
    #[command(
        after_help = "Examples:\n  permguard completion zsh > \"${fpath[1]}/_permguard\"\n  permguard completion bash >> ~/.bashrc"
    )]
    Completion {
        /// The shell to generate for.
        shell: clap_complete::Shell,
    },
    /// Initialize a permguard workspace in the working directory.
    #[command(
        after_help = "Examples:\n  permguard init\n  permguard init release-pipeline --language cedar,rego"
    )]
    Init {
        /// The workspace name, written into the manifest: `permguard-workspace` when left out.
        /// Over a manifest already here, it must be the manifest's own, or be left out.
        name: Option<String>,
        /// The languages to author in (comma-separated): `cedar` when left out. Over a manifest
        /// already here, they must be the manifest's own, or be left out.
        #[arg(long, value_delimiter = ',')]
        language: Option<Vec<String>>,
    },
    /// Manage the named remote servers of this workspace.
    Remote {
        #[command(subcommand)]
        action: RemoteAction,
    },
    /// Clone a remote ledger into a fresh workspace directory.
    #[command(
        after_help = "Examples:\n  permguard clone permguard://acme.com/global/eu-west-1/platform/control-plane/billing/tenants/platform/profile/native/zones/delivery/ledgers/release-pipeline\n  permguard clone permguard://acme.com/global/eu-west-1/platform/control-plane/billing/tenants/platform/profile/native/zones/delivery/ledgers/release-pipeline ./release-pipeline --url https://localhost:6443"
    )]
    Clone {
        /// The ledger to clone, by its reference:
        /// `permguard://…/<tenant>/control-plane/<name>/tenants/<tenant>/profile/native/zones/<zone>/ledgers/<ledger>[@<ref>]`.
        reference: String,
        /// Where to clone; defaults to the ledger name.
        directory: Option<std::path::PathBuf>,
        /// Where the Control Plane is reached, `https://host[:port][/prefix]`, instead of
        /// resolving its identifier; kept as `origin`'s.
        #[arg(long, value_name = "URL")]
        url: Option<String>,
    },
    /// Bind this workspace to a remote ledger and materialize it.
    #[command(
        after_help = "Examples:\n  permguard checkout origin/tenants/platform/profile/native/zones/delivery/ledgers/release-pipeline\n  permguard checkout origin/tenants/platform/profile/native/zones/delivery/ledgers/release-pipeline@main"
    )]
    Checkout {
        /// The ledger to bind to: `<remote>/tenants/<tenant>/profile/native/zones/<zone>/ledgers/<ledger>[@<ref>]`, or its full reference.
        reference: String,
    },
    /// Fetch the latest changes, verify them, and land them in the working tree.
    #[command(after_help = "Examples:\n  permguard pull\n  permguard pull -v\n  \
                            permguard pull --resolved")]
    Pull {
        /// Accept the working tree as already reconciled with the incoming
        /// head: land what is missing and advance, instead of refusing the
        /// files both sides changed. Use it after merging a conflict by hand.
        #[arg(long)]
        resolved: bool,
    },
    /// Scan the sources and build the local snapshot.
    #[command(
        after_help = "Examples:\n  permguard refresh\n  permguard refresh -o json | jq '.root'"
    )]
    Refresh,
    /// Refresh plus every local check: manifest, identities, duplicates.
    #[command(after_help = "Examples:\n  permguard validate\n  permguard validate -o json")]
    Validate,
    /// Check that the policies decide what the cases say they decide — offline.
    ///
    /// The step between `validate` and `plan`: `validate` answers whether the workspace is well
    /// formed, this answers whether it is *right*, against the same engines a data plane uses and
    /// before anything is pushed.
    #[command(
        after_help = "Examples:\n  permguard test\n  permguard -w examples/release-pipeline test\n  permguard test tests/release.yml\n  permguard test --name separation -v\n  permguard test --remote\n  permguard test --remote --tenant 2000000000000077 --zone delivery --ledger release-pipeline\n  permguard test -o json | jq '.failed'"
    )]
    Test {
        /// The case files or folders to run. The workspace's `tests` folder when left out.
        #[arg(value_name = "PATH")]
        path: Vec<String>,

        /// Only cases whose name contains this text.
        #[arg(long, value_name = "PATTERN")]
        name: Option<String>,

        /// Ask every case under this profile, whatever its request names.
        #[arg(long, value_name = "PROFILE")]
        profile: Option<String>,

        /// List the cases and what they expect, and decide nothing.
        #[arg(long)]
        list: bool,

        /// Ask the tracked data plane instead of deciding here.
        ///
        /// A different question, and the one worth asking after `apply`: not *do my sources decide
        /// this*, but *does the ledger that is deployed still decide this*. It is what catches a
        /// mirror that has not caught up, a commit a plane refuses to serve, and a ledger somebody
        /// else applied to.
        ///
        /// A Permguard plane records every decision — one that cannot record refuses to decide
        /// rather than decide unrecorded — so a suite run this way writes its cases into the
        /// decision log as real decisions. Point it at a plane whose log you are willing to have
        /// them in.
        #[arg(long)]
        remote: bool,

        /// The tenant of the zone `--zone` names: `platform` when left out, or an Account ID.
        #[arg(long, value_name = "TENANT", requires = "zone")]
        tenant: Option<String>,

        /// The zone to ask, overriding the workspace.
        #[arg(long, alias = "zone-id", value_name = "ZONE", requires = "remote")]
        zone: Option<String>,

        /// The ledger to ask, overriding the workspace.
        #[arg(long, value_name = "LEDGER", requires = "remote")]
        ledger: Option<String>,
    },
    /// Show what apply would change: the working tree against the tracked head, offline.
    ///
    /// The tracked head is what the last `pull` or `apply` converged on. A commit somebody else
    /// applied since is not seen until the next `pull`; `verify` is the command that asks the
    /// remote where it stands.
    #[command(after_help = "Examples:\n  permguard plan\n  permguard plan -o json")]
    Plan,
    /// Plan, then push the changes to the remote ledger.
    #[command(
        after_help = "Examples:\n  permguard apply\n  permguard apply -m \"require a signed artifact before approval\""
    )]
    Apply {
        /// The commit message. It cannot be empty.
        #[arg(short, long, default_value = "apply", value_parser = commit_message)]
        message: String,
    },
    /// Show the commit history of the tracked ref, newest first.
    #[command(
        after_help = "Examples:\n  permguard history\n  permguard history --limit 5\n  permguard history -o json | jq '.commits[].commit'"
    )]
    History {
        /// At most this many commits, newest first. Absent: the whole chain.
        #[arg(long, value_name = "N", value_parser = positive_count)]
        limit: Option<usize>,
    },
    /// Show what this workspace tracks and where it stands — offline.
    #[command(after_help = "Examples:\n  permguard status\n  permguard status -o json")]
    Status,
    /// Inspect the local object store.
    Objects {
        #[command(subcommand)]
        action: ObjectsAction,
    },
    /// Verify the remote head statement and the local closure.
    #[command(after_help = "Examples:\n  permguard verify\n  permguard verify -o json")]
    Verify,
    /// Ask a data plane for an authorization decision.
    #[command(
        after_help = "Examples:\n  permguard check -f request.json\n  cat request.json | permguard check -f -\n  permguard check -f request.json --zone delivery --ledger release-pipeline -o json\n  permguard check -f request.json --tenant 2000000000000077 --zone delivery --ledger release-pipeline\n  permguard check --profile pipeline --subject Workload:ci-pipeline --action artifact:upload --resource Release:v2.4.0"
    )]
    Check(CheckArgs),
    /// Read the decisions a data plane recorded.
    ///
    /// Every subcommand reads from an offset that belongs to the consumer, and the control plane
    /// keeps no cursor: two people running `permguard decisions tail` at once do not interfere,
    /// and neither can back-pressure the plane that is deciding.
    Decisions {
        #[command(subcommand)]
        action: DecisionsAction,
    },
    /// Read the events a data plane recorded, and verify them.
    ///
    /// The control plane is the only supported remote source: a data plane's journal is a shipping
    /// buffer, holding what its own policies still read and what has not yet been acknowledged, so
    /// a read there would answer differently depending on which plane it reached.
    ///
    /// Every subcommand reads from an offset that belongs to the consumer, and the control plane
    /// keeps no cursor: two people running `permguard events tail` at once do not interfere, and
    /// neither can back-pressure the plane that is recording.
    Events {
        #[command(subcommand)]
        action: EventsAction,
    },
    /// The partition's Audit Plane: a tenant's trails, the query across them, each Host's liveness.
    ///
    /// The Audit Plane is the one the Platform Plane names.
    ///
    /// Every read asks `audit.read` toward that Audit Plane, on `plane/audit/tenant/<tenant>/*`,
    /// or on `plane/audit/*` for the Hosts.
    Audit {
        #[command(subcommand)]
        action: AuditPlaneAction,
    },
    /// The partition's Platform Plane: which Authority, Audit and Inventory Plane it names.
    ///
    /// Read without a token at `auth.client.platform_endpoint`, or resolved from
    /// `auth.client.platform`; under `auth.client.platform_anchor`, only from a server proved to
    /// be that identifier.
    Platform {
        #[command(subcommand)]
        action: PlatformAction,
    },
    /// The partition's Inventory Plane: what every Host reports it runs, the one the Platform
    /// Plane names.
    ///
    /// Read under `inventory.read`, a platform operation, with a token toward the Inventory
    /// Plane, at the address the Platform Plane publishes. Advisory: an address says where, never
    /// who.
    Inventory {
        #[command(subcommand)]
        action: InventoryAction,
    },
    /// Walk the discovery chain from one address: the process, each plane, each interface.
    ///
    /// The address is a process's telemetry listener or a plane's public one; every link is
    /// followed over HTTP or HTTPS, the operator's token never sent, and the credential shown to
    /// every listener that asks for a client certificate. A link that does not answer is shown and
    /// makes the exit 69; a listener that asks for a client certificate, with no credential given,
    /// is shown asking for one and makes the exit 64; a retired interface is shown, not an error.
    #[command(
        after_help = "Examples:\n  permguard discover http://127.0.0.1:5443\n  permguard discover https://control.example:6443 -o json"
    )]
    Discover {
        /// The address to start from: `scheme://host:port`, HTTP or HTTPS.
        url: String,
        /// How long to wait for one request, in seconds, at least 1.
        #[arg(long, default_value = "5", value_name = "SECONDS", value_parser = clap::value_parser!(u64).range(1..))]
        timeout: u64,
    },
    /// Report what each Permguard plane is, and whether it is willing to be sent work.
    ///
    /// Every plane is probed and reported, whether it answers or not: a plane that is down is a
    /// line in the report, not a failure of the command. A plane that answers is asked for its
    /// health too, so `ready`, `degraded` and `unhealthy` are told apart rather than all reported
    /// as reachable.
    #[command(
        after_help = "Examples:\n  permguard inspect\n  permguard inspect --timeout 2 -o json"
    )]
    Inspect {
        /// How long to wait for one request, in seconds, at least 1.
        #[arg(long, default_value = "5", value_name = "SECONDS", value_parser = clap::value_parser!(u64).range(1..))]
        timeout: u64,
    },
}

/// What to read, and how far.
#[derive(Debug, Subcommand)]
pub enum DecisionsAction {
    /// List a page of decisions, oldest first.
    #[command(
        after_help = "Examples:\n  permguard decisions list --zone delivery --ledger release-pipeline\n  permguard decisions list --tenant 2000000000000077 --zone delivery --ledger release-pipeline\n  permguard decisions list --decision deny --since 2026-08-01T00:00:00Z"
    )]
    List(DecisionsQuery),
    /// Follow the decisions as they arrive.
    #[command(
        after_help = "Examples:\n  permguard decisions tail --follow\n  permguard decisions tail --decision deny --follow"
    )]
    Tail {
        #[command(flatten)]
        query: DecisionsQuery,
        /// Keep reading instead of stopping at the end of what is held.
        #[arg(long)]
        follow: bool,
    },
    /// Show one decision, by the identifier the caller was given back.
    #[command(
        after_help = "Examples:\n  permguard decisions get 0198f3f2-7c1a-7e2b-9f4c-1d2e3a4b5c6d\n  permguard decisions get 0198f3f2-7c1a-7e2b-9f4c-1d2e3a4b5c6d -o json"
    )]
    Get {
        /// The decision's own identifier, as it appeared in `context.id`.
        id: String,
        #[command(flatten)]
        query: DecisionsQuery,
    },
    /// Show which key signed which stretch of one producer stream, public keys included.
    ///
    /// The offset-ranged companion to `verify --keys`: fetched once and kept, it names exactly
    /// the keys a range of records needs, without reaching the producer that signed them.
    #[command(
        after_help = "Examples:\n  permguard decisions signers --pdp pdp-eu-1 --instance 7f3c\n  permguard decisions signers --pdp pdp-eu-1 --instance 7f3c --from-seq 1000 -o json\n  permguard decisions signers --tenant 2000000000000077 --pdp pdp-eu-1 --instance 7f3c"
    )]
    Signers {
        #[command(flatten)]
        query: SignersQuery,
        /// The first offset of the range to name keys for, inclusive.
        #[arg(long, value_name = "SEQ")]
        from_seq: Option<u64>,
        /// The last offset of the range, inclusive. Absent means to the head.
        #[arg(long, value_name = "SEQ")]
        until_seq: Option<u64>,
    },
    /// Read in bulk, resumably: every page, from an offset, to standard output.
    ///
    /// With `-o json` or `-o yaml` the output is a self-contained archive, records, envelopes and
    /// inclusion paths with their scope, which `decisions verify --file` checks offline.
    #[command(
        after_help = "Examples:\n  permguard decisions export -o json > decisions.json\n  permguard decisions export --pdp pdp-eu-1 --instance 7f3c --verify --keys data-plane-keys.json"
    )]
    Export(DecisionsQuery),
    /// Verify a decision export offline: the chain or the inclusion paths, and the signatures.
    ///
    /// `--keys` is required: a path supplied by the same archive proves nothing about who
    /// produced it until the batch envelope verifies against an independently supplied key.
    /// Exits `2` when the archive does not verify.
    #[command(
        after_help = "Examples:\n  permguard decisions verify --file decisions.json --keys data-plane-keys.json\n  permguard decisions verify --file decisions.json --keys data-plane-keys.json -o json"
    )]
    Verify {
        /// A JSON or YAML archive produced by `decisions export`, verified without contacting a
        /// server.
        #[arg(long, value_name = "FILE")]
        file: String,
        /// The producers' keys: the `keys export` of each producer's `data.attest` ring, or a
        /// JWKS. Repeat it, one per producer, for a tenant view several Hosts decided; a
        /// combined set does too. A batch signed by a key none of them carries fails the check.
        #[arg(long, value_name = "FILE", required = true)]
        keys: Vec<String>,
    },
}

/// What to read, and how far.
#[derive(Debug, Subcommand)]
pub enum EventsAction {
    /// List a page of events, oldest first.
    #[command(
        after_help = "Examples:\n  permguard events list --zone acme --ledger agent-governance\n  permguard events list --tenant 2000000000000077 --zone acme --ledger agent-governance\n  permguard events list --event-type permguard.dogwood.event.v1 --kind request"
    )]
    List(EventsQuery),
    /// Follow the events as they arrive.
    #[command(
        after_help = "Examples:\n  permguard events tail --follow\n  permguard events tail --kind error --follow"
    )]
    Tail {
        #[command(flatten)]
        query: EventsQuery,
        /// Keep reading instead of stopping at the end of what is held.
        #[arg(long)]
        follow: bool,
    },
    /// Show one occurrence, by the identifier its caller stated.
    #[command(
        after_help = "Examples:\n  permguard events get 01J8Z9\n  permguard events get 01J8Z9 -o json"
    )]
    Get {
        /// The occurrence's own identifier, as the submission stated it.
        event_id: String,
        #[command(flatten)]
        query: EventsQuery,
    },
    /// Show which key signed which stretch of each producer stream, public keys included.
    ///
    /// The offset-ranged companion to `verify --keys`: fetched once and kept, it names exactly
    /// the keys a range of records needs, without reaching the producer that signed them.
    #[command(
        after_help = "Examples:\n  permguard events signers --zone acme --ledger agent-governance\n  permguard events signers --from-seq 1000 --until-seq 2000 -o json > signers.json"
    )]
    Signers {
        #[command(flatten)]
        query: EventsQuery,
        /// The first offset of the range to name keys for, inclusive.
        #[arg(long, value_name = "SEQ")]
        from_seq: Option<u64>,
        /// The last offset of the range, inclusive. Absent means to the head.
        #[arg(long, value_name = "SEQ")]
        until_seq: Option<u64>,
        /// Resume after a truncated page: the `next` cursor it returned, as
        /// `class/producer/instance`.
        #[arg(long, value_name = "CURSOR")]
        after: Option<String>,
    },
    /// Read a finite snapshot in bulk, resumably: every page, to standard output.
    ///
    /// The snapshot is fixed by the first page's watermark, so an export of a ledger that is still
    /// recording terminates. Events written after it belong to a later export.
    #[command(
        after_help = "Examples:\n  permguard events export -o json > events.json\n  permguard events export --event-type permguard.dogwood.event.v1 --verify --keys plane-keys.json"
    )]
    Export(EventsQuery),
    /// Verify what is held: the chain, the Merkle inclusion, and the signatures.
    ///
    /// `--keys` is required: a Merkle path supplied by the same archive proves nothing about who
    /// produced it until the batch envelope verifies against an independently supplied producer
    /// key.
    #[command(
        after_help = "Examples:\n  permguard events verify --zone acme --ledger agent-governance\n  permguard events verify --file events.json --keys plane-keys.json -o json"
    )]
    Verify {
        /// Verify a JSON or YAML archive produced by `events export`, without contacting a server.
        #[arg(long, value_name = "FILE")]
        file: Option<String>,
        #[command(flatten)]
        query: EventsQuery,
    },
}

/// What to read, and how to narrow it.
#[derive(Debug, clap::Args)]
pub struct EventsQuery {
    /// The tenant of the zone `--zone` names: `platform` when left out, or an Account ID. Only
    /// that tenant's events are read.
    #[arg(long, value_name = "TENANT", requires = "zone")]
    pub tenant: Option<String>,

    /// The zone whose events to read, overriding the workspace.
    #[arg(long, alias = "zone-id", value_name = "ZONE")]
    pub zone: Option<String>,

    /// The ledger whose events to read, overriding the workspace.
    #[arg(long, value_name = "LEDGER")]
    pub ledger: Option<String>,

    /// Read one producer's whole stream instead of one tenant's records.
    ///
    /// The most powerful read in the system — every tenant's events — and the only one from which
    /// a producer chain can be verified end to end. Written as 32 hex digits or as a UUID.
    #[arg(long, value_name = "PRODUCER", requires = "instance", value_parser = stream_id)]
    pub producer: Option<String>,

    /// Which incarnation of that producer, as 32 hex digits or as a UUID.
    #[arg(long, value_name = "INSTANCE", requires = "producer", value_parser = stream_id)]
    pub instance: Option<String>,

    /// The registered producer class, when reading a stream. Defaults to the data plane's.
    #[arg(long, value_name = "CLASS")]
    pub producer_class: Option<String>,

    /// Where to resume from: the `next` a previous page returned. Paginate on `more`, not on
    /// `next`: every page carries a `next`, even when nothing follows it.
    #[arg(long, value_name = "OFFSET")]
    pub from: Option<String>,

    /// How many records to read at once, at least 1.
    #[arg(
        long,
        default_value = "100",
        value_name = "N",
        value_parser = positive_count
    )]
    pub limit: usize,

    /// How many bytes to read at once. The server clamps both bounds.
    #[arg(long, value_name = "BYTES")]
    pub limit_bytes: Option<u64>,

    /// Only events of these registered types. Repeatable.
    ///
    /// A first-class filter rather than a predicate over everything: the store keeps a bounded
    /// index per type, so asking for one does not read every other type the ledger retains.
    #[arg(long = "event-type", value_name = "TYPE")]
    pub event_types: Vec<String>,

    /// Only events of this runtime kind — Dogwood's `request`, `response`, `error`.
    #[arg(long, value_name = "KIND")]
    pub kind: Option<String>,

    /// Only events decided under this profile.
    #[arg(long, value_name = "PROFILE")]
    pub profile: Option<String>,

    /// Only events addressed to this policy partition.
    #[arg(long, value_name = "PARTITION")]
    pub policy_partition: Option<String>,

    /// Only events at or after this RFC 3339 instant.
    #[arg(long, value_name = "TIMESTAMP", value_parser = rfc3339_instant)]
    pub since: Option<String>,

    /// Only events at or before this RFC 3339 instant.
    #[arg(long, value_name = "TIMESTAMP", value_parser = rfc3339_instant)]
    pub until: Option<String>,

    /// Only events in this Dogwood history partition, by the key's digest.
    #[arg(long, value_name = "DIGEST")]
    pub history: Option<String>,

    /// Ask for the signed envelopes and inclusion paths, and check them.
    #[arg(long)]
    pub verify: bool,

    /// The producers' keys, for `--verify`: the `keys export` of each producer's `data.attest`
    /// ring, or a JWKS. Repeat it, one per producer, for a view several Hosts produced; a
    /// combined set does too. A batch signed by a key none of them carries fails the check.
    #[arg(long, value_name = "FILE")]
    pub keys: Vec<String>,

    /// Read the document exactly as asked, even inside a workspace.
    #[arg(long)]
    pub ignore_workspace: bool,
}

/// Which way a decision went, as `--decision` spells it.
///
/// An enumeration rather than a free string, so that a misspelling is refused at the command line
/// instead of quietly filtering to another answer, and so that the help lists the values the way
/// `--output` lists its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum Decision {
    /// Only the requests that were allowed.
    Permit,
    /// Only the requests a policy refused or nothing permitted.
    Deny,
    /// Only the requests that could not be evaluated: refused, and not by a policy.
    Indeterminate,
}

impl From<Decision> for crate::decisions::Outcome {
    fn from(decision: Decision) -> Self {
        match decision {
            Decision::Permit => Self::Permit,
            Decision::Deny => Self::Deny,
            Decision::Indeterminate => Self::Indeterminate,
        }
    }
}

/// Which decisions, and how they are checked.
#[derive(Debug, clap::Args)]
pub struct DecisionsQuery {
    /// The tenant of the zone `--zone` names, or of the producer stream `--pdp` names:
    /// `platform` when left out, or an Account ID. Only that tenant's decisions are read.
    #[arg(long, value_name = "TENANT")]
    pub tenant: Option<String>,

    /// The zone whose decisions to read, overriding the workspace.
    #[arg(long, alias = "zone-id", value_name = "ZONE")]
    pub zone: Option<String>,

    /// The ledger whose decisions to read, overriding the workspace.
    #[arg(long, value_name = "LEDGER")]
    pub ledger: Option<String>,

    /// Read one producer's whole stream instead of one tenant's records.
    ///
    /// The most powerful read in the system — every tenant's decisions, which is who accessed
    /// what — and the only one from which a producer chain can be verified end to end. Named
    /// alone, its only instance the Operations API lists is read.
    #[arg(long, value_name = "PDP_ID")]
    pub pdp: Option<String>,

    /// Which incarnation of that producer.
    #[arg(long, value_name = "INSTANCE", requires = "pdp")]
    pub instance: Option<String>,

    /// Where to resume from: the `next` a previous page returned. Paginate on `more`, not on
    /// `next`: every page carries a `next`, even when nothing follows it.
    #[arg(long, value_name = "OFFSET")]
    pub from: Option<String>,

    /// How many decisions to read at once, at least 1. Marker events in the stream are not counted.
    #[arg(
        long,
        default_value = "100",
        value_name = "N",
        value_parser = positive_count
    )]
    pub limit: usize,

    /// Only decisions at or after this RFC 3339 timestamp, e.g. 2026-08-01T00:00:00Z; an export
    /// archive (`-o json` or `-o yaml`) is the whole snapshot and refuses it.
    #[arg(long, value_name = "TIMESTAMP", value_parser = rfc3339_instant)]
    pub since: Option<String>,

    /// Only permits, or only denies; an export archive (`-o json` or `-o yaml`) is the whole
    /// snapshot and refuses it.
    #[arg(long, value_enum, value_name = "DECISION")]
    pub decision: Option<Decision>,

    /// Re-compute the chain, and the signatures when a key set is given.
    ///
    /// Without `--keys` this checks that the records are a contiguous, unaltered chain — which is
    /// what the records alone can prove. With one, it also checks that the batches were signed by
    /// a key that set publishes, which is what makes the answer independent of the server that
    /// served it.
    #[arg(long)]
    pub verify: bool,

    /// The producers' keys, for `--verify`: the `keys export` of each producer's `data.attest`
    /// ring, or a JWKS. Repeat it, one per producer, for a view several Hosts produced; a
    /// combined set does too. A batch signed by a key none of them carries fails the check.
    #[arg(long, value_name = "FILE")]
    pub keys: Vec<String>,

    /// Read the document exactly as asked, even inside a workspace.
    #[arg(long)]
    pub ignore_workspace: bool,
}

/// Which producer run's signers to name. A signer manifest belongs to one run, never to a ledger
/// (BUG-0131), so `decisions signers` takes the run and nothing of `decisions list` it would not
/// honour: an offset, a page size or a scope it ignored would answer as if it had (BUG-0378).
#[derive(Debug, clap::Args)]
pub struct SignersQuery {
    /// The tenant whose runs the producer's run is looked for among: `platform` when left out,
    /// or an Account ID.
    #[arg(long, value_name = "TENANT")]
    pub tenant: Option<String>,

    /// The producer whose run to name keys for, as the records print it.
    #[arg(long, value_name = "PDP_ID")]
    pub pdp: Option<String>,

    /// Which incarnation of that producer. Named alone, the producer's only instance the Host
    /// listener lists is read.
    #[arg(long, value_name = "INSTANCE", requires = "pdp")]
    pub instance: Option<String>,
}

#[derive(Debug, Subcommand)]
pub enum RemoteAction {
    /// Add a named remote: a Control Plane, by its identifier.
    #[command(
        after_help = "Where it is reached is its `--url`, else resolved from the identifier (`permguard config resolve`); whatever answers must prove the identifier.\n\nExamples:\n  permguard remote add origin permguard://acme.com/global/eu-west-1/platform/control-plane/billing\n  permguard remote add origin permguard://acme.com/global/eu-west-1/platform/control-plane/billing --url https://gw.acme.com/billing-cp --identity sha256:21fe…"
    )]
    Add {
        /// The name this remote is known by.
        name: String,
        /// The Control Plane's identifier: `permguard://<org>/<partition>/<region>/<tenant>/control-plane/<name>`.
        identifier: String,
        /// Where it is reached, `https://host[:port][/prefix]`, instead of resolving the identifier.
        #[arg(long, value_name = "URL")]
        url: Option<String>,
        /// The fingerprint of the Host identity to pin, as `permguard host identity provision`
        /// printed it: the remote is added only if it presents that identity. Left out, the first
        /// pull shows the fingerprint and asks.
        #[arg(long, value_name = "FINGERPRINT")]
        identity: Option<String>,
    },
    /// Pin a remote to a Host identity again, after its operator reset it.
    #[command(
        after_help = "A ring rotation and an identity rotation are followed with no question; an identity reset starts a new chain, and the remote is refused until it is pinned again here, with the fingerprint its operator gives.\n\nExamples:\n  permguard remote trust origin --identity sha256:21fe…\n  permguard remote trust origin --identity sha256:21fe… -o json"
    )]
    Trust {
        /// The remote to pin, by name.
        name: String,
        /// The fingerprint of the Host identity's first key, from its operator.
        #[arg(long, value_name = "FINGERPRINT")]
        identity: String,
    },
    /// List the remotes.
    #[command(
        after_help = "Examples:\n  permguard remote list\n  permguard remote list -o json | jq '.remotes[].name'"
    )]
    List,
    /// Remove a remote.
    #[command(
        after_help = "Examples:\n  permguard remote remove origin\n  permguard remote remove origin -o json"
    )]
    Remove {
        /// The remote to remove, by name.
        name: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum ObjectsAction {
    /// List the local store: every object, its kind, and who reaches it.
    #[command(
        after_help = "Examples:\n  permguard objects list\n  permguard objects list --tracked -o json | jq '.objects[].digest'"
    )]
    List {
        /// Only objects reachable from the tracked remote head.
        #[arg(long)]
        tracked: bool,
        /// Only objects reachable from the staged snapshot.
        #[arg(long)]
        staged: bool,
    },
    /// Remove objects nothing reaches.
    #[command(
        after_help = "An interrupted pull, a snapshot nobody applied, a policy version the head has moved past.

Examples:\n  permguard objects prune --dry-run\n  permguard objects prune\n  permguard objects prune --dry-run -o json | jq '.bytes'"
    )]
    Prune {
        /// Report what would go, and remove nothing.
        #[arg(long)]
        dry_run: bool,
    },
    /// Print one object.
    #[command(after_help = "Default view: a blob's content; otherwise `--human`.

Examples:\n  permguard objects cat sha256:0d757bf6828225c716b7b49cda3bde7f5087ca49ed582b85d7ae38ad38e9ee26 --human\n  permguard objects cat sha256:0d757bf6828225c716b7b49cda3bde7f5087ca49ed582b85d7ae38ad38e9ee26 --raw > object.cbor")]
    Cat {
        /// The object, by the digest `objects list` reports.
        digest: String,
        /// The exact stored bytes (canonical CBOR), for piping.
        #[arg(long, conflicts_with_all = ["content", "inspect", "human"])]
        raw: bool,
        /// A blob's payload, nothing else.
        #[arg(long, conflicts_with_all = ["inspect", "human"])]
        content: bool,
        /// Every field, as a structured report (works with -o json/yaml).
        #[arg(long, conflicts_with = "human")]
        inspect: bool,
        /// A reading for people: commits like a log, trees as a listing.
        #[arg(long)]
        human: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum ConfigAction {
    /// Show every setting, its value, and which layer that value came from.
    #[command(
        after_help = "Examples:\n  permguard config show\n  permguard config show -o json | jq '.settings[].origin'"
    )]
    Show,
    /// Print one setting's value, and nothing else.
    #[command(
        after_help = "Examples:\n  permguard config get control-plane.identifier\n  permguard config get auth.client.platform_endpoint\n  permguard config get credential.cert -o json"
    )]
    Get {
        /// The setting to read.
        key: String,
    },
    /// Write one setting into the configuration file.
    #[command(
        after_help = "Examples:\n  permguard config set auth.client.platform_endpoint https://platform.acme.com:11443\n  permguard config set auth.client.platform permguard://acme.com/global/eu-west-1/platform/platform-plane\n  permguard config set auth.client.platform_anchor ~/.permguard/acme-ca.pem\n  permguard config set credential.cert ~/.permguard/mario.pem\n  permguard config set credential.key ~/.permguard/mario.key\n  permguard config set credential.spiffe.socket unix:///run/spire/sockets/agent.sock\n  permguard config set auth.client.scope decision.evaluate\n  permguard config set control-plane.identifier permguard://acme.com/global/eu-west-1/platform/control-plane/billing\n  permguard config set data-plane.identifier permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-01\n  permguard config set control-plane.endpoint https://permguard.internal:6443"
    )]
    Set {
        /// The setting to write.
        key: String,
        /// The value to write.
        value: String,
    },
    /// Take settings back out of the configuration file.
    #[command(
        after_help = "Examples:\n  permguard config reset control-plane.endpoint\n  permguard config reset"
    )]
    Reset {
        /// The setting to reset. Every setting, when left out.
        key: Option<String>,
    },
    /// Where the Planes an identifier or a prefix covers are reached: the resolution entries.
    Resolve {
        #[command(subcommand)]
        action: ResolveAction,
    },
}

#[derive(Debug, Subcommand)]
pub enum ResolveAction {
    /// Add an entry, replacing one with the same key.
    #[command(
        after_help = "The key is an identifier, or a prefix ending with `/`, matched segment by segment; the longest that covers a Plane wins, and an address with no port takes the kind's.\n\nExamples:\n  permguard config resolve add permguard://acme.com/global/eu-west-1/platform/control-plane/billing https://localhost:6443\n  permguard config resolve add permguard://acme.com/global/ https://permguard.acme.internal"
    )]
    Add {
        /// An identifier, or a prefix ending with `/`.
        key: String,
        /// Where what it covers is reached.
        url: String,
    },
    /// List the entries, longest key first.
    #[command(
        after_help = "Examples:\n  permguard config resolve list\n  permguard config resolve list -o json"
    )]
    List,
    /// Remove an entry.
    #[command(
        after_help = "Examples:\n  permguard config resolve remove permguard://acme.com/global/\n  permguard config resolve remove permguard://acme.com/global/eu-west-1/platform/control-plane/billing -o json"
    )]
    Remove {
        /// The entry's key, as `add` was given it.
        key: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum TenantsAction {
    /// Fence a tenant on the Control Plane `control-plane.identifier` names.
    #[command(
        args_conflicts_with_subcommands = true,
        after_help = "`open` and `suspended` go to each other, either to `deleting`, which is final. The generation rises; each Data Plane replica acknowledges it in its next mirror round. `status` reads the fence, `exclude` takes a replica out of a deletion.

Examples:\n  permguard tenants fence 2000000000000170 --state suspended\n  permguard tenants fence 2000000000000170 --state open --expected-revision 3 -o json\n  permguard tenants fence status platform"
    )]
    Fence {
        /// The tenant: `platform` or an Account ID.
        tenant: Option<String>,
        /// `open`, `suspended` or `deleting`.
        #[arg(long, value_parser = ["open", "suspended", "deleting"])]
        state: Option<String>,
        /// The generation the change is made against; another is refused `revision_conflict`.
        #[arg(long, value_name = "N")]
        expected_revision: Option<u64>,
        #[command(subcommand)]
        action: Option<FenceAction>,
    },
}

#[derive(Debug, Subcommand)]
pub enum FenceAction {
    /// Show a tenant's fence and every participant replica.
    #[command(
        after_help = "Each replica, the generation it acknowledged and, under `deleting`, whether it is cleaned, excluded or pending.

Examples:\n  permguard tenants fence status platform\n  permguard tenants fence status 2000000000000170 -o json"
    )]
    Status {
        /// The tenant: `platform` or an Account ID.
        tenant: String,
    },
    /// Exclude a replica that has not acknowledged its cleanup from a tenant's deletion.
    #[command(
        after_help = "Under `deleting` only, and no membership is revoked. `stopped`: the replica is stopped, as you state it, recorded with your name. `expired`: its last mirror round is older than the `expire_after` it reported plus `time.max_clock_skew`.\n\nUnder `operations.dual_control` (`regulated`) `stopped` takes a second principal: without `--plan` the exclusion is planned and refused `plan_approvals_missing` naming the plan; another principal holding `tenants.fence` approves it with `tenants fence approve`; then run the same exclusion again with `--plan`.

Examples:\n  permguard tenants fence exclude 2000000000000170 --data-plane permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-01 --barrier expired\n  permguard tenants fence exclude 2000000000000170 --data-plane permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-01 --host 01a26437-4af8-7cdf-a862-9ef8d58f9abf --barrier stopped\n  permguard tenants fence exclude 2000000000000170 --data-plane permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-01 --host 01a26437-4af8-7cdf-a862-9ef8d58f9abf --barrier stopped --plan 0198f2b0-0000-7000-8000-000000000043"
    )]
    Exclude {
        /// The tenant: `platform` or an Account ID.
        tenant: String,
        /// The Data Plane's identifier.
        #[arg(long, value_name = "IDENTIFIER")]
        data_plane: String,
        /// One replica's Host; every pending replica of the Data Plane when left out.
        #[arg(long, value_name = "HOST_ID")]
        host: Option<String>,
        /// `stopped` or `expired`.
        #[arg(long, value_parser = ["stopped", "expired"])]
        barrier: String,
        /// With `stopped` under `operations.dual_control`: the plan the refusal named, once
        /// another principal approved it.
        #[arg(long, value_name = "PLAN")]
        plan: Option<String>,
    },
    /// Approve another principal's planned `stopped` exclusion, under `operations.dual_control`.
    #[command(
        after_help = "Holding `tenants.fence` on the tenant; never your own plan, and once each. `tenants fence status` lists the plans with the exclusion each holds.

Examples:\n  permguard tenants fence status 2000000000000170\n  permguard tenants fence approve 2000000000000170 0198f2b0-0000-7000-8000-000000000043"
    )]
    Approve {
        /// The tenant: `platform` or an Account ID.
        tenant: String,
        /// The plan, as the refusal `plan_approvals_missing` named it.
        plan: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum ZonesAction {
    /// Create a zone.
    #[command(
        after_help = "Names are lowercase a-z, 0-9, `-` and `_`, unique within their tenant.

Examples:\n  permguard zones create delivery\n  permguard zones create delivery -o json"
    )]
    Create {
        /// The zone's name.
        name: String,
    },
    /// List zones — every one, or a page at a time, in the order of their ids.
    #[command(
        after_help = "Examples:\n  permguard zones list\n  permguard zones list --page-size 50\n  permguard zones list --page-size 50 --page-token <next_page_token>\n  permguard zones list -o json | jq '.zones[].name'"
    )]
    List {
        /// One page of at most this many zones, 1 to 1000. Absent, with no --page-token: every
        /// zone, every page read.
        #[arg(long, value_name = "N", value_parser = clap::value_parser!(u32).range(1..=1000))]
        page_size: Option<u32>,
        /// The page after the one that answered this `next_page_token`.
        #[arg(long, value_name = "TOKEN")]
        page_token: Option<String>,
    },
    /// Show one zone, by name or id.
    #[command(
        after_help = "Examples:\n  permguard zones get delivery\n  permguard zones get 01a02b7b-e9e8-73c2-9aa9-a95039e7bdf6 -o json"
    )]
    Get {
        /// The zone, by name or id.
        zone: String,
    },
    /// Update a zone's name, with `--name`.
    #[command(after_help = "The id never changes.

Examples:\n  permguard zones update delivery --name delivery-eu\n  permguard zones update 01a02b7b-e9e8-73c2-9aa9-a95039e7bdf6 --name delivery-eu -o json")]
    Update {
        /// The zone, by name or id.
        zone: String,
        /// The new name.
        #[arg(long)]
        name: String,
        /// The revision the change is made against; absent, the one a read just before answers.
        /// Another revision on the server refuses the change as `revision_conflict`.
        #[arg(long, value_name = "N", value_parser = clap::value_parser!(u64).range(1..))]
        expected_revision: Option<u64>,
    },
    /// Delete a zone.
    #[command(after_help = "Refused while it still holds ledgers.

Examples:\n  permguard zones delete delivery\n  permguard zones delete delivery -o json")]
    Delete {
        /// The zone, by name or id.
        zone: String,
        /// The revision the change is made against; absent, the one a read just before answers.
        /// Another revision on the server refuses the change as `revision_conflict`.
        #[arg(long, value_name = "N", value_parser = clap::value_parser!(u64).range(1..))]
        expected_revision: Option<u64>,
    },
    /// Import an archive another Host exported into an existing zone.
    #[command(
        after_help = "Every ledger of it is imported, under its name at the source.

Examples:\n  permguard zones import delivery.export --as delivery --mode re-home --bundle source.bundle --pin sha256:…\n  permguard zones import delivery.export --as evidence --mode archive --bundle source.bundle --pin sha256:…"
    )]
    Import {
        /// The archive file an export wrote.
        file: PathBuf,
        /// The zone to import into, by name or id: it exists.
        #[arg(long = "as", value_name = "ZONE")]
        target: String,
        /// `archive` keeps the archive as foreign evidence, never served; `re-home` creates new
        /// ledgers under this Host, serving once an operator pushes a head.
        #[arg(long, value_parser = ["archive", "re-home"])]
        mode: String,
        /// The source Host's keys bundle: a JSON file `{"manifest": "<base64url>", "items":
        /// ["<base64url>", …]}`, the pages its Operations API answers joined.
        #[arg(long, value_name = "FILE")]
        bundle: PathBuf,
        /// The source Host's identity pin.
        #[arg(long)]
        pin: String,
    },
    /// Export every ledger of a zone: the signed archive the plane's Host answers, written to a
    /// new file.
    #[command(
        after_help = "Examples:\n  permguard zones export delivery --out delivery.export\n  permguard zones export delivery --out delivery.export -o json"
    )]
    Export {
        /// The zone, by name or id.
        zone: String,
        /// Where the archive is written: a new file, readable by its owner only.
        #[arg(long, value_name = "FILE")]
        out: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
pub enum LedgersAction {
    /// Create a ledger inside a zone.
    #[command(after_help = "Names are unique within their zone.

Examples:\n  permguard ledgers create --zone delivery release-pipeline\n  permguard ledgers create --zone delivery release-pipeline -o json")]
    Create {
        /// The zone, by name or id.
        #[arg(long, alias = "zone-id")]
        zone: String,
        /// The ledger's name.
        name: String,
    },
    /// List a zone's ledgers — every one, or a page at a time.
    #[command(
        after_help = "Examples:\n  permguard ledgers list --zone delivery\n  permguard ledgers list --zone delivery --page 2 --size 50\n  permguard ledgers list --zone delivery -o json | jq '.ledgers[].id'"
    )]
    List {
        /// The zone, by name or id.
        #[arg(long, alias = "zone-id")]
        zone: String,
        /// Which page of the listing, counted from 0. Absent: everything.
        #[arg(long, value_name = "N")]
        page: Option<u32>,
        /// How many entries per page, at least 1 (server-capped). Absent with --page: 100.
        #[arg(long, value_name = "N", value_parser = clap::value_parser!(u32).range(1..))]
        size: Option<u32>,
    },
    /// Show one ledger, by name or id.
    #[command(
        after_help = "Examples:\n  permguard ledgers get --zone delivery release-pipeline\n  permguard ledgers get --zone delivery 01a02b87-818c-79d7-b171-e9f7d3645083 -o json"
    )]
    Get {
        /// The zone, by name or id.
        #[arg(long, alias = "zone-id")]
        zone: String,
        /// The ledger, by name or id.
        ledger: String,
    },
    /// Update a ledger's name, with `--name`.
    #[command(after_help = "The id never changes.

Examples:\n  permguard ledgers update --zone delivery release-pipeline --name release-pipeline-v2\n  permguard ledgers update --zone delivery release-pipeline --name release-pipeline-v2 -o json")]
    Update {
        /// The zone, by name or id.
        #[arg(long, alias = "zone-id")]
        zone: String,
        /// The ledger, by name or id.
        ledger: String,
        /// The new name.
        #[arg(long)]
        name: String,
        /// The revision the change is made against; absent, the one a read just before answers.
        /// Another revision on the server refuses the change as `revision_conflict`.
        #[arg(long, value_name = "N", value_parser = clap::value_parser!(u64).range(1..))]
        expected_revision: Option<u64>,
    },
    /// Archive a ledger: it stays readable and mirrored, and takes no push until restored.
    #[command(
        after_help = "Examples:\n  permguard ledgers archive --zone delivery release-pipeline\n  permguard ledgers archive --zone delivery release-pipeline --expected-revision 3 -o json"
    )]
    Archive {
        /// The zone, by name or id.
        #[arg(long, alias = "zone-id")]
        zone: String,
        /// The ledger, by name or id.
        ledger: String,
        /// The revision the change is made against; absent, the one a read just before answers.
        /// Another revision on the server refuses the change as `revision_conflict`.
        #[arg(long, value_name = "N", value_parser = clap::value_parser!(u64).range(1..))]
        expected_revision: Option<u64>,
    },
    /// Restore an archived ledger: it takes pushes again.
    #[command(
        after_help = "Examples:\n  permguard ledgers restore --zone delivery release-pipeline\n  permguard ledgers restore --zone delivery release-pipeline -o json"
    )]
    Restore {
        /// The zone, by name or id.
        #[arg(long, alias = "zone-id")]
        zone: String,
        /// The ledger, by name or id.
        ledger: String,
        /// The revision the change is made against; absent, the one a read just before answers.
        /// Another revision on the server refuses the change as `revision_conflict`.
        #[arg(long, value_name = "N", value_parser = clap::value_parser!(u64).range(1..))]
        expected_revision: Option<u64>,
    },
    /// Import a one-ledger archive another Host exported, as `<zone>/<name>`: the zone exists, the
    /// name is free.
    #[command(
        after_help = "Examples:\n  permguard ledgers import release.export --as delivery/release --mode re-home --bundle source.bundle --pin sha256:…\n  permguard ledgers import release.export --as delivery/release-2026 --mode archive --bundle source.bundle --pin sha256:…"
    )]
    Import {
        /// The archive file an export wrote.
        file: PathBuf,
        /// Where it lands, `<zone>/<name>`: the ledger re-homed, or the archive kept.
        #[arg(long = "as", value_name = "ZONE/NAME")]
        target: String,
        /// `archive` keeps the archive as foreign evidence, never served; `re-home` creates new
        /// ledgers under this Host, serving once an operator pushes a head.
        #[arg(long, value_parser = ["archive", "re-home"])]
        mode: String,
        /// The source Host's keys bundle: a JSON file `{"manifest": "<base64url>", "items":
        /// ["<base64url>", …]}`, the pages its Operations API answers joined.
        #[arg(long, value_name = "FILE")]
        bundle: PathBuf,
        /// The source Host's identity pin.
        #[arg(long)]
        pin: String,
    },
    /// Export a ledger: the signed archive the plane's Host answers, written to a new file.
    #[command(
        after_help = "Examples:\n  permguard ledgers export --zone delivery release-pipeline --out release.export\n  permguard ledgers export --zone delivery release-pipeline --out release.export -o json"
    )]
    Export {
        /// The zone, by name or id.
        #[arg(long, alias = "zone-id")]
        zone: String,
        /// The ledger, by name or id.
        ledger: String,
        /// Where the archive is written: a new file, readable by its owner only.
        #[arg(long, value_name = "FILE")]
        out: PathBuf,
    },
    /// Delete a ledger.
    #[command(
        after_help = "Examples:\n  permguard ledgers delete --zone delivery release-pipeline\n  permguard ledgers delete --zone delivery release-pipeline -o json"
    )]
    Delete {
        /// The zone, by name or id.
        #[arg(long, alias = "zone-id")]
        zone: String,
        /// The ledger, by name or id.
        ledger: String,
        /// The revision the change is made against; absent, the one a read just before answers.
        /// Another revision on the server refuses the change as `revision_conflict`.
        #[arg(long, value_name = "N", value_parser = clap::value_parser!(u64).range(1..))]
        expected_revision: Option<u64>,
    },
}

/// What `permguard check` was told.
///
/// A document or the flags that describe one, plus which store to ask about —
/// see [`crate::target`] for how that is resolved.
#[derive(Debug, Args)]
pub struct CheckArgs {
    /// The request document (the `permguard.api.pdp.native.v1` payload). `-` reads standard input.
    ///
    /// A document is sent as written, so it excludes the flags that describe a request of their
    /// own: `--subject`, `--action`, `--resource` and `--context` beside `-f` are a mistake, and
    /// used to be ignored without a word.
    #[arg(
        short,
        long,
        value_name = "FILE",
        conflicts_with_all = ["subject", "action", "resource", "context"]
    )]
    pub file: Option<String>,

    /// The tenant of the zone `--zone` names: `platform` when left out, or an Account ID.
    #[arg(long, value_name = "TENANT", requires = "zone")]
    pub tenant: Option<String>,

    /// The zone to ask about, overriding the workspace and the document.
    #[arg(long, alias = "zone-id", value_name = "ZONE")]
    pub zone: Option<String>,

    /// The ledger to ask about, overriding the workspace and the document.
    #[arg(long, value_name = "LEDGER")]
    pub ledger: Option<String>,

    /// Which of the ledger's profiles to evaluate. `default` when absent.
    #[arg(long, value_name = "PROFILE")]
    pub profile: Option<String>,

    /// Whom the decision is about, as `type:id`.
    #[arg(long, value_name = "TYPE:ID")]
    pub subject: Option<String>,

    /// The operation, e.g. `read`.
    #[arg(long, value_name = "NAME")]
    pub action: Option<String>,

    /// What it targets, as `type:id`.
    #[arg(long, value_name = "TYPE:ID")]
    pub resource: Option<String>,

    /// Environmental attributes, as a JSON object.
    #[arg(long, value_name = "JSON")]
    pub context: Option<String>,

    /// Send the document exactly as written, even inside a workspace.
    #[arg(long)]
    pub ignore_workspace: bool,
}

/// What `permguard host` works on.
#[derive(Debug, Subcommand)]
pub enum HostAction {
    /// The Host's recovery principal, offline.
    Grants {
        #[command(subcommand)]
        action: HostGrantsAction,
    },
    /// Read and manage the Host identity.
    #[command(after_help = "Provisioning and emergency reset remain offline.")]
    Identity {
        #[command(subcommand)]
        action: IdentityAction,
    },
    /// Legal and incident holds that keep ledgers from the garbage collection.
    #[command(
        after_help = "A hold keeps a ledger, or a zone's ledgers; holds are kept offline, on a stopped server's volume."
    )]
    Holds {
        #[command(subcommand)]
        action: HoldsAction,
    },
    /// Membership enrollment, approval and lifecycle operations on the Operations API.
    Members {
        #[command(subcommand)]
        action: MembersAction,
    },
    /// The streams the Host produces and consumes, read through the Operations API.
    Streams {
        #[command(subcommand)]
        action: StreamsAction,
    },
    /// The Host's key rings, through the Operations API.
    #[command(
        after_help = "Their keys, epochs and bindings, rotation, revocation and the verification bundle."
    )]
    Keys {
        #[command(subcommand)]
        action: KeysAction,
    },
    /// The Host's audit trails: records, signed checkpoints and fixed-frontier exports.
    Audit {
        #[command(subcommand)]
        action: AuditAction,
    },
    /// The Host's effective configuration and its dynamic revisions.
    Config {
        #[command(subcommand)]
        action: HostConfigAction,
    },
    /// The phase of the Host, every Plane and every service, with reasons.
    #[command(
        after_help = "It also prints the assurance profile, with its added controls and relaxations.

Examples:\n  permguard host status\n  permguard --host-endpoint grpcs://host.example:9443 host status --host permguard://acme.com/global/eu-west-1/platform/host/01a26437-4af8-7cdf-a862-9ef8d58f9abf -o json"
    )]
    Status,
    /// The plan receipts of two-step changes, and the countersignature dual control requires.
    Plans {
        #[command(subcommand)]
        action: PlansAction,
    },
    /// Application-consistent backups: prepare, finalize or abort, and list.
    Backup {
        #[command(subcommand)]
        action: HostBackupAction,
    },
    /// The history this Host imports from its coordinator for `shared` consistency.
    Imports {
        #[command(subcommand)]
        action: HostImportsAction,
    },
    /// What this Host trusts of the Authority Plane: its Host identity.
    Authority {
        #[command(subcommand)]
        action: HostAuthorityAction,
    },
    /// Each space's credential: the credential the Host and each Plane it runs prove who they
    /// are with.
    Credential {
        #[command(subcommand)]
        action: HostCredentialAction,
    },
    /// The Host's spaces, offline, every instance of the Host stopped.
    Spaces {
        #[command(subcommand)]
        action: HostSpacesAction,
    },
}

/// `permguard host spaces …`: offline, on the `--volume` of a stopped Host or the backend
/// `--server-config` names.
#[derive(Debug, Subcommand)]
pub enum HostSpacesAction {
    /// Remove the space `--space` names, by its plane id, with its files or rows: the only step
    /// that removes a space.
    #[command(
        after_help = "Offline, every instance of the Host stopped: it holds the volume's lock, or the Host's lease on `postgresql-s3`. Confirmed by the space's identifier, typed at the terminal or given with --confirm; recorded in the Host's trail, a security mutation `restore reconcile` replays. A space keeps its identifier for life: to change its kind or identifier, remove it, then name the new one in the configuration, and the next start adds it. A start whose configuration still names the space removed adds it again as a new, empty space.\n\nExamples:\n  permguard host spaces remove --volume /var/lib/permguard --space 0198f2aa-0000-7000-8000-000000000002\n  permguard host spaces remove --server-config /etc/permguard/config.yml --space 0198f2aa-0000-7000-8000-000000000002 --confirm permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-01 -o json"
    )]
    Remove {
        /// The space's identifier, the confirmation the terminal would ask for: what a run
        /// without a terminal names.
        #[arg(long, value_name = "IDENTIFIER")]
        confirm: Option<String>,
    },
}

/// `permguard host credential …`.
#[derive(Debug, Subcommand)]
pub enum HostCredentialAction {
    /// Each space's credential: its identifier, credential, source, expiry and `x5t#S256`.
    #[command(
        after_help = "The Host's first, then each space by its plane id; its kind is `files`, with the custody that holds the key when it is no file, or `svid`, with its SPIFFE ID; the issuer is its certificate's. Under `identity.read` on the Host, through its Operations API.\n\nExamples:\n  permguard host credential show\n  permguard --host-endpoint https://localhost:5444 host credential show -o json"
    )]
    Show,
}

/// `permguard host authority …`.
#[derive(Debug, Subcommand)]
pub enum HostAuthorityAction {
    /// Give, or confirm, the Authority Plane's Host identity this Host trusts: one command.
    #[command(
        after_help = "A Host trusts the first Host identity of the Authority Plane it sees, and follows a succession that identity signs; any other is refused, and so are its tokens, until it is confirmed here. A new installation of the Authority Plane needs it; a `dr` keeps the Host identity and does not. --host names the Host whose trust changes, which the Host reached must be. Under `identity.admin` on the Host, recorded in its trail. Without dual control it acts at once. Under `operations.dual_control` (`regulated`) it records a plan and waits, at most --wait and never past the plan's expiry, until another operator holding `identity.admin` approves it (`permguard host plans approve <plan>`), then the trust takes effect; interrupted or out of time, the same command run again resumes the same plan.\n\nExamples:\n  permguard host authority trust --host permguard://acme.com/global/eu-west-1/platform/host/01a26437-4af8-7cdf-a862-9ef8d58f9abf --identity sha256:21fe…\n  permguard host authority trust --host permguard://acme.com/global/eu-west-1/platform/host/01a26437-4af8-7cdf-a862-9ef8d58f9abf --identity sha256:21fe… --reason \"the Authority Plane was installed again\" --wait 1h -o json"
    )]
    Trust {
        /// The first fingerprint of the Authority Plane's Host identity, as `permguard host
        /// identity show` prints it on the Authority Plane's Host.
        #[arg(long, value_name = "FINGERPRINT")]
        identity: String,
        /// Why, kept in the audit.
        #[arg(
            long,
            default_value = "an operator confirmed the Authority Plane's Host identity"
        )]
        reason: String,
        /// Under dual control, how long to wait for the approval, such as 30s, 15m or 2h.
        #[arg(long, value_name = "DURATION", default_value = "15m", value_parser = duration)]
        wait: std::time::Duration,
    },
}

/// `permguard host imports …` (BUG-0128).
#[derive(Debug, Subcommand)]
pub enum HostImportsAction {
    /// The gaps of the imported history: what `shared-bounded` withholds its decisions for.
    Gaps {
        #[command(subcommand)]
        action: HostImportGapsAction,
    },
}

/// `permguard host imports gaps …` (BUG-0128).
#[derive(Debug, Subcommand)]
pub enum HostImportGapsAction {
    /// Accept the open gaps of one origin's run over one ledger.
    #[command(
        after_help = "`shared-bounded` then decides again without the missing history. The gaps stay on the record, marked when and by whom, and the acceptance is audited \
`host.imports.gap_accepted`; the run is still not imported past them. The origin, the run and \
the ledger are as `host.membership.import_gap` logs them.

Examples:\n  permguard host imports gaps accept --resource plane/data/tenant/platform/profile/native/zone/01a0…/ledger/01a1… --origin 0198… --run fb70… --reason \"history before 2026-11 is not needed\"\n  permguard host imports gaps accept --resource plane/data/tenant/platform/profile/native/zone/01a0…/ledger/01a1… --origin 0198… --run fb70… --reason \"origin decommissioned\" -o json"
    )]
    Accept {
        /// The ledger: `plane/data/tenant/<tenant>/profile/native/zone/<zone id>/ledger/<ledger id>`.
        #[arg(long)]
        resource: String,
        /// The origin Host: its UUID text, as `host.membership.import_gap` logs it, or 32 hex digits.
        #[arg(long)]
        origin: String,
        /// The origin's run, 32 hex digits.
        #[arg(long)]
        run: String,
        /// Why the missing history may be decided without, recorded in the audit trail.
        #[arg(long)]
        reason: String,
    },
}

/// `permguard host keys …` (TC-2).
#[derive(Debug, Subcommand)]
pub enum KeysAction {
    /// List the key rings the Host composes, with their epochs and key counts.
    #[command(
        after_help = "Examples:\n  permguard host keys list\n  permguard --host-endpoint grpcs://host.example:9443 host keys list -o json"
    )]
    List,
    /// Print one ring's public keys, epoch and binding, and beside them where each key stands.
    #[command(
        after_help = "Examples:\n  permguard host keys show host.operations\n  permguard host keys show 0198f2aa-0000-7000-8000-000000000002.data.attest -o json"
    )]
    Show {
        /// The ring, as `host keys list` names it: `host.operations`, or a space's set
        /// `<plane_id>.<kind>`, `0198…0001.control.attest`.
        ring: String,
    },
    /// Rotate a ring: its next key is prepublished, then activated.
    #[command(
        after_help = "Examples:\n  permguard host keys rotate host.operations --expected-epoch 3\n  permguard host keys rotate 0198f2aa-0000-7000-8000-000000000001.control.attest --expected-epoch 1 -o json"
    )]
    Rotate {
        /// The ring, as `host keys list` names it: `host.operations`, or a space's set
        /// `<plane_id>.<kind>`, `0198…0001.control.attest`.
        ring: String,
        /// The ring's epoch the operator read; a ring that moved is refused.
        #[arg(long)]
        expected_epoch: u64,
    },
    /// Revoke a key of a ring: a terminal compromise transition, planned then run.
    Revoke {
        #[command(subcommand)]
        action: KeyRevokeAction,
    },
    /// The signed public verification bundle of a resource.
    Bundle {
        #[command(subcommand)]
        action: BundleAction,
    },
}

/// Two-step key revocation.
#[derive(Debug, Subcommand)]
pub enum KeyRevokeAction {
    /// Plan a key's revocation and write its private confirmation file.
    #[command(
        after_help = "Examples:\n  permguard host keys revoke plan host.operations 9f2c… --reason compromise --out revoke.json\n  permguard host keys revoke plan 0198f2aa-0000-7000-8000-000000000002.data.attest 9f2c… --reason compromise --compromised-at 2026-10-01T00:00:00Z --out revoke.json -o json"
    )]
    Plan {
        /// The ring, as `host keys list` names it: `host.operations`, or a space's set
        /// `<plane_id>.<kind>`, `0198…0001.control.attest`.
        ring: String,
        /// The key's id, as `host keys show` prints it.
        kid: String,
        /// Why the key is revoked.
        #[arg(long)]
        reason: String,
        /// Since when the key is held compromised, RFC 3339.
        #[arg(long, value_name = "INSTANT", value_parser = rfc3339_instant)]
        compromised_at: Option<String>,
        /// The ring's epoch the operator read.
        #[arg(long)]
        expected_epoch: Option<u64>,
        /// A new owner-only file that receives the plan.
        #[arg(long, value_name = "FILE")]
        out: PathBuf,
    },
    /// Run a planned key revocation.
    #[command(
        after_help = "Examples:\n  permguard host keys revoke run host.operations --confirm-file revoke.json\n  permguard host keys revoke run 0198f2aa-0000-7000-8000-000000000002.data.attest --confirm-file revoke.json -o json"
    )]
    Run {
        /// The ring, as `host keys list` names it: `host.operations`, or a space's set
        /// `<plane_id>.<kind>`, `0198…0001.control.attest`.
        ring: String,
        /// The private plan file written by `revoke plan`.
        #[arg(long, value_name = "FILE")]
        confirm_file: PathBuf,
    },
}

/// `permguard host keys bundle …`.
#[derive(Debug, Subcommand)]
pub enum BundleAction {
    /// Write a resource's verification bundle to a new owner-only file.
    #[command(
        after_help = "Every page at one frontier: the signed manifest and its items, base64url, as `ledgers import --bundle` reads it.

Examples:\n  permguard host keys bundle export --resource plane/control/tenant/platform/profile/native/zone/z1 --out bundle.json\n  permguard --host-endpoint grpcs://host.example:9443 host keys bundle export --resource host --out bundle.json -o json"
    )]
    Export {
        /// The resource, in the Operations API's grammar.
        #[arg(long)]
        resource: String,
        /// A new owner-only file that receives the bundle.
        #[arg(long, value_name = "FILE")]
        out: PathBuf,
    },
}

/// `permguard host audit …` (TC-2), under `audit.read` on the resource; `checkpoint` under
/// `audit.checkpoint`.
#[derive(Debug, Subcommand)]
pub enum AuditAction {
    /// Print one page of a trail's records, its gaps and the cursor of the next page.
    #[command(
        after_help = "Examples:\n  permguard host audit query --class security --resource host\n  permguard host audit query --class operations --resource plane/control --from 2026-10-01T00:00:00Z --to 2026-10-02T00:00:00Z -o json"
    )]
    Query {
        /// The trail's class: `security`, `operations` or `access`.
        #[arg(long)]
        class: String,
        /// The trail's resource, in the Operations API's grammar.
        #[arg(long)]
        resource: String,
        /// The earliest record time, RFC 3339, inclusive.
        #[arg(long, value_name = "INSTANT", value_parser = rfc3339_instant)]
        from: Option<String>,
        /// The latest record time, RFC 3339, inclusive.
        #[arg(long, value_name = "INSTANT", value_parser = rfc3339_instant)]
        to: Option<String>,
        /// Where the page starts, as the page before printed it.
        #[arg(long)]
        cursor: Option<String>,
        /// How many records the page carries, 1 to 1000.
        #[arg(long)]
        limit: Option<u32>,
    },
    /// Print a trail's signed checkpoints and the keys that cover them.
    #[command(
        after_help = "Examples:\n  permguard host audit checkpoints --class security --resource host\n  permguard host audit checkpoints --class security --resource host --period 2026-10-01 -o json"
    )]
    Checkpoints {
        /// The trail's class.
        #[arg(long)]
        class: String,
        /// The trail's resource, in the Operations API's grammar.
        #[arg(long)]
        resource: String,
        /// One UTC day, `YYYY-MM-DD`; every day when left out.
        #[arg(long)]
        period: Option<String>,
        /// A new directory each checkpoint is written to, as `audit verify --checkpoint` reads it.
        #[arg(long)]
        out: Option<std::path::PathBuf>,
    },
    /// Checkpoint a trail now, up to its last record, and print the checkpoint.
    #[command(
        after_help = "Keep it apart: `audit verify --checkpoint` proves the trail from it.

Examples:\n  permguard host audit checkpoint --class security --resource host\n  permguard host audit checkpoint --class security --resource host --out held.cose"
    )]
    Checkpoint {
        /// The trail's class.
        #[arg(long)]
        class: String,
        /// The trail's resource, in the Operations API's grammar.
        #[arg(long)]
        resource: String,
        /// A new owner-only file that receives the checkpoint's COSE envelope, the file
        /// `audit verify --checkpoint` reads.
        #[arg(long, value_name = "FILE")]
        out: Option<PathBuf>,
    },
    /// Write a trail's export, every page at one frontier with its verification metadata, to a
    /// new owner-only file.
    #[command(
        after_help = "Examples:\n  permguard host audit export --class security --resource host --out audit.json\n  permguard host audit export --class security --resource host --frontier 120 --out audit.json -o json"
    )]
    Export {
        /// The trail's class.
        #[arg(long)]
        class: String,
        /// The trail's resource, in the Operations API's grammar.
        #[arg(long)]
        resource: String,
        /// The sequence the export stops before; the trail's next one when left out.
        #[arg(long)]
        frontier: Option<u64>,
        /// A new owner-only file that receives the export.
        #[arg(long, value_name = "FILE")]
        out: PathBuf,
    },
    /// Copy the trails a stopped server keeps on `postgresql-s3` into a new directory, offline.
    ///
    /// The trails as the file backend lays them out, and the `host.operations` keys that sign
    /// their checkpoints, for the server binary's `audit verify` to check.
    #[command(
        after_help = "Then: `permguard-control-plane audit verify --directory <out>/trails --keys <out>/host.operations.keys.json`. The keys come from the database too: an independent verification takes them from an export kept apart. On files the volume's trails are read where they are.

Examples:\n  permguard host audit copy --server-config /etc/permguard/server.yaml --out ./audit-copy\n  permguard host audit copy --server-config server.yaml --out ./audit-copy -o json"
    )]
    Copy {
        /// A new directory that receives the trails and the keys.
        #[arg(long, value_name = "DIRECTORY")]
        out: PathBuf,
    },
}

/// `permguard host config …` (TC-2).
#[derive(Debug, Subcommand)]
pub enum HostConfigAction {
    /// Print the Host's effective configuration, each value with the layer it came from,
    /// secrets masked.
    #[command(
        after_help = "Examples:\n  permguard host config show --effective\n  permguard host config show --effective -o yaml"
    )]
    Show {
        /// The effective configuration: what the Host runs with.
        #[arg(long, required = true)]
        effective: bool,
    },
}

/// `permguard host plans …` (TC-2).
#[derive(Debug, Subcommand)]
pub enum PlansAction {
    /// List the plans whose operation the caller may do, with their approvals.
    #[command(
        after_help = "Examples:\n  permguard host plans list\n  permguard host plans list --status pending -o json"
    )]
    List {
        /// Only plans in this status: `pending`, `ready`, `consumed` or `expired`.
        #[arg(long)]
        status: Option<String>,
    },
    /// Approve another principal's plan: the countersignature dual control requires.
    #[command(after_help = "A principal never approves its own plan.

Examples:\n  permguard host plans approve 0123456789abcdef0123456789abcdef\n  permguard host plans approve 0123456789abcdef0123456789abcdef -o json")]
    Approve {
        /// The plan's id, as `host plans list` prints it.
        plan_id: String,
    },
}

/// `permguard host holds …` (WP-7.3c): offline, on the `--volume` of a stopped server.
#[derive(Debug, Subcommand)]
pub enum HoldsAction {
    /// Hold a ledger or a zone from the garbage collection, or a quarantined batch past retention.
    #[command(
        group(clap::ArgGroup::new("deadline").required(true).args(["expires_at", "review_at"])),
        after_help = "The hold lasts until it expires or is released; a review date keeps it and only marks it due.

Examples:\n  permguard host holds add --volume ./volume --resource plane/control/tenant/platform/profile/native/zone/01a0…/ledger/01a1… --owner legal@acme --reason \"litigation 2026-17\" --review-at 2027-01-01T00:00:00Z\n  permguard host holds add --volume ./volume --resource plane/control/tenant/platform/profile/native/zone/01a0… --owner security@acme --reason \"incident 42\" --expires-at 2026-12-31T00:00:00Z -o json\n  permguard host holds add --volume ./volume --resource plane/audit/quarantine/01a26437-…/sha256:9f2c… --owner security@acme --reason \"incident 42\" --review-at 2027-01-01T00:00:00Z"
    )]
    Add {
        /// The ledger or the zone, by ids: `plane/control/tenant/<tenant>/profile/native/zone/<id>/ledger/<id>` or
        /// `plane/control/tenant/<tenant>/profile/native/zone/<id>`; or a quarantined batch, by
        /// the Host's id and the batch's digest `permguard audit hosts` prints:
        /// `plane/audit/quarantine/<host_id>/sha256:<hex>`.
        #[arg(long)]
        resource: String,
        /// Who answers for the hold.
        #[arg(long)]
        owner: String,
        /// Why the hold is taken.
        #[arg(long)]
        reason: String,
        /// When the hold stops keeping, RFC 3339.
        #[arg(long, value_name = "INSTANT", value_parser = rfc3339_instant)]
        expires_at: Option<String>,
        /// When the hold is due for review, RFC 3339; it keeps past it.
        #[arg(long, value_name = "INSTANT", value_parser = rfc3339_instant)]
        review_at: Option<String>,
    },
    /// List the holds, each with where it stands: `active`, `review_due` or `expired`.
    #[command(
        after_help = "Examples:\n  permguard host holds list --volume ./volume\n  permguard host holds list --volume ./volume -o json"
    )]
    List,
    /// Check the hold files against the index their operations keep, exiting 2 on any disagreement.
    #[command(
        after_help = "Examples:\n  permguard host holds verify --volume ./volume\n  permguard host holds verify --volume ./volume -o json"
    )]
    Verify,
    /// Release a hold: what it kept follows the garbage collection's rules again.
    #[command(
        after_help = "Examples:\n  permguard host holds release --volume ./volume 01a2…\n  permguard host holds release --volume ./volume 01a2… -o json"
    )]
    Release {
        /// The hold's id, as `list` prints it.
        id: String,
    },
}

/// One stream of one resource: `<plane> <type> --resource <resource>`.
#[derive(Debug, clap::Args)]
pub struct StreamArgs {
    /// The plane that declares the stream, as `host streams list` names it.
    pub plane: String,
    /// The stream's type, as `host streams list` names it.
    pub stream_type: String,
    /// The stream's resource, in the Operations API's grammar, such as
    /// `plane/data/tenant/<tenant>/profile/native/zone/<zone>/ledger/<ledger>`.
    #[arg(long)]
    pub resource: String,
}

/// `permguard host streams …`: what the Host's stream engine holds, under `streams.read`.
#[derive(Debug, Subcommand)]
pub enum StreamsAction {
    /// List the declared streams, each resource's state and the retention class.
    #[command(
        after_help = "Examples:\n  permguard host streams list\n  permguard host streams list -o json"
    )]
    List,
    /// Print the producer's and the consumers' frontiers of one stream.
    #[command(
        after_help = "Examples:\n  permguard host streams frontier data decisions --resource plane/data/tenant/platform/profile/native/zone/z1/ledger/l1\n  permguard --host-endpoint grpcs://host.example:9443 host streams frontier data events --resource plane/data/tenant/platform/profile/native/zone/z1/ledger/l1 -o json"
    )]
    Frontier(StreamArgs),
    /// Print the key spans each run of one stream is signed under.
    #[command(
        after_help = "Examples:\n  permguard host streams signers data decisions --resource plane/data/tenant/platform/profile/native/zone/z1/ledger/l1\n  permguard --host-endpoint grpcs://host.example:9443 host streams signers data events --resource plane/data/tenant/platform/profile/native/zone/z1/ledger/l1 -o json"
    )]
    Signers(StreamArgs),
    /// Print the run history of one stream.
    #[command(
        after_help = "Each run, open or ended, how far it was sealed and acknowledged, and what it still holds.

Examples:\n  permguard host streams runs data decisions --resource plane/data/tenant/platform/profile/native/zone/z1/ledger/l1\n  permguard --host-endpoint grpcs://host.example:9443 host streams runs data events --resource plane/data/tenant/platform/profile/native/zone/z1/ledger/l1 -o json"
    )]
    Runs(StreamArgs),
    /// Print who one stream is shipped to and how far each subscription acknowledged.
    #[command(
        after_help = "Examples:\n  permguard host streams subscriptions data decisions --resource plane/data/tenant/platform/profile/native/zone/z1/ledger/l1\n  permguard --host-endpoint grpcs://host.example:9443 host streams subscriptions data events --resource plane/data/tenant/platform/profile/native/zone/z1/ledger/l1 -o json"
    )]
    Subscriptions(StreamArgs),
    /// Print the durable gaps of one stream: each run whose prefix retention deleted.
    #[command(
        after_help = "Examples:\n  permguard host streams gaps data decisions --resource plane/data/tenant/platform/profile/native/zone/z1/ledger/l1\n  permguard --host-endpoint grpcs://host.example:9443 host streams gaps data events --resource plane/data/tenant/platform/profile/native/zone/z1/ledger/l1 -o json"
    )]
    Gaps(StreamArgs),
    /// Print the retained prefix anchors of one stream.
    #[command(
        after_help = "Examples:\n  permguard host streams anchors data decisions --resource plane/data/tenant/platform/profile/native/zone/z1/ledger/l1\n  permguard --host-endpoint grpcs://host.example:9443 host streams anchors data events --resource plane/data/tenant/platform/profile/native/zone/z1/ledger/l1 -o json"
    )]
    Anchors(StreamArgs),
}

/// `permguard host identity …`: the Host identity locally and through the Operations API.
#[derive(Debug, Subcommand)]
pub enum IdentityAction {
    /// Provision the Host identity, required before the first start from the `production` profile up.
    #[command(
        after_help = "Prints the witness to keep outside the volume and give the server as `host.identity.witness`. Written once; a volume already provisioned is refused.

Examples:\n  permguard host identity provision --volume /var/lib/permguard\n  permguard host identity provision --volume ./volume --suite pg-p256-sha256-v1 -o json\n  permguard host identity provision --volume /var/lib/permguard/volume --if-missing --server-config /etc/permguard/config.yml"
    )]
    Provision {
        /// The identity key's suite.
        #[arg(long, default_value = "pg-ed25519-sha256-v1")]
        suite: String,
        /// Provision only a volume that has no identity yet, and say so of one that has, printing
        /// nothing of it: what an orchestrator runs before every start (an init container).
        #[arg(long)]
        if_missing: bool,
    },
    /// Print the Host identity: its id, subject, epoch and fingerprints.
    #[command(
        after_help = "The witness is printed at provisioning only, never read back from the volume it is meant to check.

Examples:\n  permguard host identity show\n  permguard --host-endpoint grpcs://host.example:9443 host identity show -o json"
    )]
    Show,
    /// Prove the Control Plane at a Peer API and print the Host identity its proof binds.
    #[command(
        after_help = "This Host opens a `prove` session to the address with its own token: the server's credential and its first-contact proof must name the identifier, under the published Identity Sources. Nothing is pinned.\n\nExamples:\n  permguard host identity verify https://cp.billing.example:5445 --identifier permguard://acme.com/global/eu-west-1/platform/control-plane/billing\n  permguard host identity verify https://cp.billing.example:5445 --identifier permguard://acme.com/global/eu-west-1/platform/control-plane/billing --fingerprint sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef -o json"
    )]
    Verify {
        /// The Control Plane's Peer API, `https://<host>:<port>`.
        url: String,
        /// The Control Plane expected there, `permguard://…/control-plane/<name>`.
        #[arg(long)]
        identifier: String,
        /// The Host identity's first fingerprint expected out of band: refused when the one
        /// proved differs.
        #[arg(long)]
        fingerprint: Option<String>,
    },
    /// Rotate the identity key to the next epoch: the current key signs the succession.
    #[command(
        after_help = "Examples:\n  permguard host identity rotate --expected-epoch 1\n  permguard --host-endpoint grpcs://host.example:9443 host identity rotate --expected-epoch 3 -o json"
    )]
    Rotate {
        /// The epoch `show` printed: a rotation from another is refused.
        #[arg(long)]
        expected_epoch: u64,
    },
    /// Reset the Host identity, offline and in an emergency only.
    ///
    /// No coordinator is reached, so every membership this Host is a member of is marked
    /// `orphaned` and its coordinator named, every one it coordinates is ended here, and a new
    /// identity replaces the old. The normal reset, with revocation receipts, runs through the
    /// Operations API.
    Reset {
        #[command(subcommand)]
        action: ResetAction,
    },
}

/// `permguard host members …`: grants and the memberships' lifecycle.
#[derive(Debug, Subcommand)]
pub enum MembersAction {
    /// The grants of a Control Plane's space: who may join it, inside what, and how a join is
    /// approved.
    #[command(
        after_help = "--space names the Control Plane's space the grants are of, by its identifier: the token's resource; required."
    )]
    Grants {
        #[command(subcommand)]
        action: GrantsAction,
    },
    /// List pending enrollment requests.
    #[command(
        after_help = "--space lists what that space coordinates; --host, on a member, what its Host holds, in every space of it.\n\nExamples:\n  permguard host members pending --space permguard://acme.com/global/eu-west-1/platform/control-plane/billing\n  permguard --host-endpoint https://member.example:5444 host members pending --host permguard://acme.com/global/eu-west-1/platform/host/01a26437-4af8-7cdf-a862-9ef8d58f9abf -o json"
    )]
    Pending,
    /// Approve and optionally narrow a pending membership.
    #[command(
        after_help = "Examples:\n  permguard host members approve --space permguard://acme.com/global/eu-west-1/platform/control-plane/billing 0198f2aa-0000-7000-8000-000000000002 --expected-revision 1\n  permguard host members approve 0198f2aa-0000-7000-8000-000000000002 --expected-revision 1 --narrow narrow.json -o json"
    )]
    Approve {
        /// The membership UUID.
        id: String,
        /// The membership revision read by the operator.
        #[arg(long)]
        expected_revision: u64,
        /// A closed JSON `NarrowView` file.
        #[arg(long, value_name = "FILE")]
        narrow: Option<PathBuf>,
        /// A closed JSON `LeasePolicy` file: the lease policy the manifest signs; the default policy without it.
        #[arg(long, value_name = "FILE")]
        lease_policy: Option<PathBuf>,
        /// A closed JSON `AssuranceOffer` file.
        #[arg(long, value_name = "FILE")]
        assurance_result: Option<PathBuf>,
        /// The member name: lowercase letters, digits, `-`, `_`, `.`.
        #[arg(long)]
        name: Option<String>,
        /// A group of the member; repeat for several.
        #[arg(long = "group", value_name = "GROUP")]
        groups: Vec<String>,
    },
    /// Rename a member or change its groups.
    #[command(
        after_help = "Examples:\n  permguard host members record --space permguard://acme.com/global/eu-west-1/platform/control-plane/billing 0198f2aa-0000-7000-8000-000000000002 --expected-revision 2 --name dp-eu-1\n  permguard host members record 0198f2aa-0000-7000-8000-000000000002 --expected-revision 2 --group eu --group payments -o json"
    )]
    Record {
        /// The UUID of one of the member's memberships.
        id: String,
        /// The membership revision read by the operator.
        #[arg(long)]
        expected_revision: u64,
        /// The member name: lowercase letters, digits, `-`, `_`, `.`.
        #[arg(long)]
        name: Option<String>,
        /// A group of the member; repeat for several.
        #[arg(long = "group", value_name = "GROUP")]
        groups: Vec<String>,
    },
    /// Reject a pending membership.
    #[command(
        after_help = "Examples:\n  permguard host members reject --space permguard://acme.com/global/eu-west-1/platform/control-plane/billing 0198f2aa-0000-7000-8000-000000000002 --expected-revision 1 --reason declined\n  permguard host members reject 0198f2aa-0000-7000-8000-000000000002 --expected-revision 1 --reason declined -o json"
    )]
    Reject(MemberChangeArgs),
    /// List memberships — every one, or a page at a time, in the order of their ids.
    #[command(
        after_help = "--space lists what that space coordinates; --host, on a member, what its Host holds, in every space of it.\n\nExamples:\n  permguard host members list --space permguard://acme.com/global/eu-west-1/platform/control-plane/billing\n  permguard --host-endpoint https://member.example:5444 host members list --host permguard://acme.com/global/eu-west-1/platform/host/01a26437-4af8-7cdf-a862-9ef8d58f9abf\n  permguard host members list --page-size 50\n  permguard host members list --page-size 50 --page-token <next_page_token>\n  permguard host members list -o json"
    )]
    List {
        /// One page of at most this many memberships, 1 to 1000. Absent, with no --page-token:
        /// every membership, every page read.
        #[arg(long, value_name = "N", value_parser = clap::value_parser!(u32).range(1..=1000))]
        page_size: Option<u32>,
        /// The page after the one that answered this `next_page_token`.
        #[arg(long, value_name = "TOKEN")]
        page_token: Option<String>,
    },
    /// Get one membership.
    #[command(
        after_help = "--space names the space that coordinates it; --host, on a member, its Host.\n\nExamples:\n  permguard host members get --space permguard://acme.com/global/eu-west-1/platform/control-plane/billing 0198f2aa-0000-7000-8000-000000000002\n  permguard --host-endpoint https://member.example:5444 host members get --host permguard://acme.com/global/eu-west-1/platform/host/01a26437-4af8-7cdf-a862-9ef8d58f9abf 0198f2aa-0000-7000-8000-000000000002 -o json"
    )]
    Get {
        /// The membership UUID.
        id: String,
    },
    /// On the member: fetch the coordinator's manifests, activating an approved membership.
    ///
    /// The manifests since the one held are fetched and recorded; this is how an approved
    /// membership becomes active on its member.
    #[command(
        after_help = "--host names the member's Host: `membership.admin` is asked there.\n\nExamples:\n  permguard --host-endpoint https://member.example:5444 host members sync --host permguard://acme.com/global/eu-west-1/platform/host/01a26437-4af8-7cdf-a862-9ef8d58f9abf 0198f2aa-0000-7000-8000-000000000002\n  permguard --host-endpoint https://member.example:5444 host members sync 0198f2aa-0000-7000-8000-000000000002 -o json"
    )]
    Sync {
        /// The membership UUID.
        id: String,
    },
    /// Suspend a membership.
    #[command(
        after_help = "Examples:\n  permguard host members suspend --space permguard://acme.com/global/eu-west-1/platform/control-plane/billing 0198f2aa-0000-7000-8000-000000000002 --expected-revision 2 --reason maintenance\n  permguard host members suspend 0198f2aa-0000-7000-8000-000000000002 --expected-revision 2 --reason maintenance -o json"
    )]
    Suspend(MemberChangeArgs),
    /// Resume a membership.
    #[command(
        after_help = "Examples:\n  permguard host members resume --space permguard://acme.com/global/eu-west-1/platform/control-plane/billing 0198f2aa-0000-7000-8000-000000000002 --expected-revision 3 --reason restored\n  permguard host members resume 0198f2aa-0000-7000-8000-000000000002 --expected-revision 3 --reason restored -o json"
    )]
    Resume(MemberChangeArgs),
    /// Fence a membership and all its sessions.
    #[command(
        after_help = "Examples:\n  permguard host members fence --space permguard://acme.com/global/eu-west-1/platform/control-plane/billing 0198f2aa-0000-7000-8000-000000000002 --expected-revision 4 --reason compromised\n  permguard host members fence 0198f2aa-0000-7000-8000-000000000002 --expected-revision 4 --reason compromised -o json"
    )]
    Fence(MemberChangeArgs),
    /// Revoke a membership through plan/run.
    Revoke {
        #[command(subcommand)]
        action: MemberRevokeAction,
    },
    /// Replace or release this Host's `control` coordinator, as a member.
    Control {
        #[command(subcommand)]
        action: MemberControlAction,
    },
    /// List live task sessions for one member, or for all members.
    #[command(
        after_help = "The sessions are the coordinator's, --space; on a member, --host, there are none.\n\nExamples:\n  permguard host members sessions\n  permguard host members sessions 0198f2aa-0000-7000-8000-000000000002\n  permguard host members sessions --space permguard://acme.com/global/eu-west-1/platform/control-plane/billing"
    )]
    Sessions {
        /// An optional membership UUID; absent means every membership.
        id: Option<String>,
    },
    /// Prove a member now or schedule its next inbound proof.
    #[command(
        after_help = "--space names the space that coordinates it, which schedules the proof; --host, on a member, its Host, which proves now.\n\nExamples:\n  permguard host members verify --space permguard://acme.com/global/eu-west-1/platform/control-plane/billing 0198f2aa-0000-7000-8000-000000000002\n  permguard --host-endpoint https://member.example:5444 host members verify --host permguard://acme.com/global/eu-west-1/platform/host/01a26437-4af8-7cdf-a862-9ef8d58f9abf 0198f2aa-0000-7000-8000-000000000002 -o json"
    )]
    Verify {
        /// The membership UUID.
        id: String,
    },
}

/// Arguments shared by reject, suspend, resume and fence.
#[derive(Debug, Args)]
pub struct MemberChangeArgs {
    /// The membership UUID.
    pub id: String,
    /// The membership revision read by the operator.
    #[arg(long)]
    pub expected_revision: u64,
    /// The accountable reason for the transition.
    #[arg(long)]
    pub reason: String,
}

/// `permguard host members grants …` (`req1-iam-community.md` Grants and delegation).
#[derive(Debug, Subcommand)]
pub enum GrantsAction {
    /// Make a grant: the instances under an identifier prefix may join, inside its selector.
    #[command(
        after_help = "A grant with no parent lies inside the selector of your own `members.grant`; one under a parent (--parent) keeps within it on every dimension: tasks, selector, prefix, expiry, approval, assurance, limits and depth. `automatic` approval needs --auto-approve-limit and --expires; a join beyond the limit waits for an operator, one beyond --max-instances is refused.\n\nExamples:\n  permguard --host-endpoint https://cp-host:5444 host members grants --space permguard://acme.com/global/eu-west-1/platform/control-plane/billing create --prefix permguard://acme.com/global/eu-west-1/platform/data-plane/ --selector \"plane/control/tenant/platform/profile/native/zone/0198f2aa-0000-7000-8000-000000000010/*\" --tasks mirror.json --approval automatic --auto-approve-limit 4 --expires 2027-12-31T00:00:00Z\n  permguard host members grants --space permguard://acme.com/global/eu-west-1/platform/control-plane/billing create --prefix permguard://acme.com/global/eu-west-1/platform/data-plane/ --selector \"plane/data/tenant/platform/profile/native/zone/0198f2aa-0000-7000-8000-000000000010/*\" --tasks ship.json --approval automatic --auto-approve-limit 4 --expires 2027-12-31T00:00:00Z\n  permguard host members grants --space permguard://acme.com/global/eu-west-1/platform/control-plane/billing create --prefix permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-01 --selector \"plane/data/tenant/platform/profile/native/zone/0198f2aa-0000-7000-8000-000000000010/*\" --tasks ship.json --approval manual -o json"
    )]
    Create {
        /// Whom it admits: an identifier prefix ending with `/`, or one identifier.
        #[arg(long)]
        prefix: String,
        /// What its members may reach, in the native form below the tenant.
        #[arg(long)]
        selector: String,
        /// A closed JSON array of membership tasks.
        #[arg(long, value_name = "FILE")]
        tasks: PathBuf,
        /// `automatic`: a join inside the grant approved at once, within its limit; or `manual`.
        #[arg(long)]
        approval: String,
        /// With `automatic`: the joins approved at once, shared by every grant under it.
        #[arg(long)]
        auto_approve_limit: Option<u64>,
        /// A join beyond it is refused outright.
        #[arg(long)]
        max_instances: Option<u64>,
        /// The levels of grants its lineage may hold from it down: 1, no grant of a grant.
        #[arg(long)]
        max_depth: Option<u64>,
        /// Its expiry, an RFC 3339 instant; required with `automatic`.
        #[arg(long)]
        expires: Option<String>,
        /// The least assurance a member's Host declares: `development`, `production` or
        /// `regulated`.
        #[arg(long)]
        min_assurance: Option<String>,
        /// The grant it is made under, one of yours.
        #[arg(long)]
        parent: Option<String>,
    },
    /// List the space's grants, a page at a time.
    #[command(
        after_help = "Examples:\n  permguard host members grants --space permguard://acme.com/global/eu-west-1/platform/control-plane/billing list\n  permguard host members grants --space permguard://acme.com/global/eu-west-1/platform/control-plane/billing list --status active -o json"
    )]
    List {
        /// `active`, `suspended`, `revoked` or `expired`; every status when absent.
        #[arg(long)]
        status: Option<String>,
        /// The grants a page holds: 100 when absent, at most 1 000.
        #[arg(long)]
        page_size: Option<u32>,
        /// Where the page starts: the `next_page_token` of the page before.
        #[arg(long)]
        page_token: Option<String>,
    },
    /// Get one grant.
    #[command(
        after_help = "Examples:\n  permguard host members grants --space permguard://acme.com/global/eu-west-1/platform/control-plane/billing get 0198f2aa-0000-7000-8000-000000000033\n  permguard host members grants --space permguard://acme.com/global/eu-west-1/platform/control-plane/billing get 0198f2aa-0000-7000-8000-000000000033 -o json"
    )]
    Get {
        /// The grant UUID.
        id: String,
    },
    /// Suspend a grant: it, every grant and every membership under it serve nothing until resumed.
    #[command(
        after_help = "Examples:\n  permguard host members grants --space permguard://acme.com/global/eu-west-1/platform/control-plane/billing suspend 0198f2aa-0000-7000-8000-000000000033 --expected-revision 1\n  permguard host members grants --space permguard://acme.com/global/eu-west-1/platform/control-plane/billing suspend 0198f2aa-0000-7000-8000-000000000033 -o json"
    )]
    Suspend(GrantChangeArgs),
    /// Resume a suspended grant.
    #[command(
        after_help = "Examples:\n  permguard host members grants --space permguard://acme.com/global/eu-west-1/platform/control-plane/billing resume 0198f2aa-0000-7000-8000-000000000033 --expected-revision 2\n  permguard host members grants --space permguard://acme.com/global/eu-west-1/platform/control-plane/billing resume 0198f2aa-0000-7000-8000-000000000033 -o json"
    )]
    Resume(GrantChangeArgs),
    /// Revoke a grant for good, with every grant and membership under it.
    #[command(
        after_help = "Examples:\n  permguard host members grants --space permguard://acme.com/global/eu-west-1/platform/control-plane/billing revoke 0198f2aa-0000-7000-8000-000000000033 --expected-revision 2\n  permguard host members grants --space permguard://acme.com/global/eu-west-1/platform/control-plane/billing revoke 0198f2aa-0000-7000-8000-000000000033 -o json"
    )]
    Revoke(GrantChangeArgs),
}

/// Arguments shared by grants suspend, resume and revoke.
#[derive(Debug, Args)]
pub struct GrantChangeArgs {
    /// The grant UUID.
    pub id: String,
    /// The grant revision read by the operator.
    #[arg(long)]
    pub expected_revision: Option<u64>,
}

/// Two-step membership revocation.
#[derive(Debug, Subcommand)]
pub enum MemberRevokeAction {
    /// Plan a membership revocation and write its private confirmation file.
    #[command(
        after_help = "At its coordinator, --space names the coordinating space and `members.revoke` is asked on the membership's selector; on its member, --host names the Host and `membership.admin` is asked there.\n\nExamples:\n  permguard --host-endpoint https://member.example:5444 host members revoke plan 0198f2aa-0000-7000-8000-000000000002 --host permguard://acme.com/global/eu-west-1/platform/host/01a26437-4af8-7cdf-a862-9ef8d58f9abf --reason retired --out revoke.json\n  permguard host members revoke plan 0198f2aa-0000-7000-8000-000000000002 --space permguard://acme.com/global/eu-west-1/platform/control-plane/billing --reason moved --out revoke.json -o json"
    )]
    Plan {
        /// The membership UUID.
        id: String,
        /// The accountable reason for revocation.
        #[arg(long)]
        reason: String,
        /// The membership revision read by the operator.
        #[arg(long)]
        expected_revision: Option<u64>,
        /// A new owner-only file that receives the plan.
        #[arg(long, value_name = "FILE")]
        out: PathBuf,
    },
    /// Run a planned membership revocation.
    #[command(
        after_help = "With the --space or the --host the plan was made with.\n\nExamples:\n  permguard --host-endpoint https://member.example:5444 host members revoke run 0198f2aa-0000-7000-8000-000000000002 --host permguard://acme.com/global/eu-west-1/platform/host/01a26437-4af8-7cdf-a862-9ef8d58f9abf --confirm-file revoke.json\n  permguard host members revoke run 0198f2aa-0000-7000-8000-000000000002 --space permguard://acme.com/global/eu-west-1/platform/control-plane/billing --confirm-file revoke.json -o json"
    )]
    Run {
        /// The membership UUID.
        id: String,
        /// The private plan file written by `revoke plan`.
        #[arg(long, value_name = "FILE")]
        confirm_file: PathBuf,
    },
}

/// A member's `control` coordinator (iteration 05): the one Control Plane whose policies it
/// serves, whose zone keys it holds and to which it ships its evidence.
#[derive(Debug, Subcommand)]
pub enum MemberControlAction {
    /// Move this Host to the `control` coordinator its configuration names now, once its streams
    /// have drained.
    ///
    /// Every stream ships until its subscriptions acknowledged it, the coordinator in force is
    /// revoked and the new one joined, inside its grants.
    #[command(
        after_help = "The new coordinator is the Control Plane the space follows, `dataPlane.control`, once its configuration names the new one.\n\nThe token is asked for the Host, `--host`. When several spaces of the Host follow a Control Plane, `--space` names the one that moves.\n\nExamples:\n  permguard host members control replace --host permguard://acme.com/global/eu-west-1/platform/host/01a26437-4af8-7cdf-a862-9ef8d58f9abf --reason \"moved to eu-2\"\n  permguard host members control replace --host permguard://acme.com/global/eu-west-1/platform/host/01a26437-4af8-7cdf-a862-9ef8d58f9abf --space permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-01 --reason \"moved to eu-2\" --drain-timeout 300 -o json"
    )]
    Replace {
        /// The accountable reason, recorded with each revocation.
        #[arg(long)]
        reason: String,
        /// Seconds the subscriptions may take to acknowledge every stream: 60 unless given, at
        /// most 3600.
        #[arg(long, value_name = "SECONDS")]
        drain_timeout: Option<u64>,
        /// Revoke even with a stream still behind, its records kept in the trail.
        #[arg(long)]
        abandon_unshipped: bool,
    },
    /// End every `control` membership this Host holds, its coordinator asked.
    ///
    /// Those of each of its spaces: the token is asked for the Host, `--host`, and no space is named.
    /// A membership whose coordinator does not acknowledge ends here as `orphaned`; nothing
    /// recorded is deleted.
    #[command(
        after_help = "Examples:\n  permguard host members control release --host permguard://acme.com/global/eu-west-1/platform/host/01a26437-4af8-7cdf-a862-9ef8d58f9abf --reason decommissioned\n  permguard host members control release --host permguard://acme.com/global/eu-west-1/platform/host/01a26437-4af8-7cdf-a862-9ef8d58f9abf --reason decommissioned -o json"
    )]
    Release {
        /// The accountable reason, recorded with each revocation.
        #[arg(long)]
        reason: String,
    },
}

/// `permguard host identity reset …`: two steps, the run consuming the plan's file.
#[derive(Debug, Subcommand)]
pub enum ResetAction {
    /// Plan the reset: every live membership and what the reset does to it, written to `--out`
    /// for the run to confirm.
    #[command(after_help = "Examples:
  permguard host identity reset plan --volume /var/lib/permguard --reason \"key compromised\" --out reset.plan
  permguard host identity reset plan --volume ./volume --reason drill --out reset.plan -o json")]
    Plan {
        /// Why, printable: kept in the plan.
        #[arg(long)]
        reason: String,
        /// Where the plan is written: a new file, readable by its owner only.
        #[arg(long, value_name = "FILE")]
        out: PathBuf,
    },
    /// Run the reset the plan in `--confirm-file` describes, refused when the volume moved since.
    #[command(after_help = "Examples:
  permguard host identity reset run --volume /var/lib/permguard --confirm-file reset.plan
  permguard host identity reset run --volume ./volume --confirm-file reset.plan -o json")]
    Run {
        /// The plan `reset plan` wrote. Not needed to complete a reset a crash interrupted.
        #[arg(long, value_name = "FILE")]
        confirm_file: Option<PathBuf>,
    },
}

/// `permguard restore …` (WP-7.9): two steps, the run consuming the plan's file.
#[cfg(feature = "volume-restore")]
#[derive(Debug, Subcommand)]
pub enum RestoreAction {
    /// Plan the restore and write the plan to `--out` for the run to confirm.
    #[command(
        after_help = "It proves the fence, scans the volume, every space and each space's tenants, and opens its keys.

Examples:
  permguard restore plan --volume /var/lib/permguard --mode dr --reason \"region lost\" --out restore.plan
  permguard restore plan --volume ./volume --mode forensic --reason audit --out restore.plan -o json"
    )]
    Plan {
        /// `dr` keeps the Host and its spaces and starts a new incarnation, its Authority and
        /// Control Planes serving once `restore reconcile` has run; `forensic` is never served;
        /// `clone` makes a new Host, which starts none of the snapshot's spaces.
        #[arg(long, value_parser = ["dr", "forensic", "clone"])]
        mode: String,
        /// Why, printable: kept in the plan.
        #[arg(long)]
        reason: String,
        /// Where the plan is written: a new file, readable by its owner only.
        #[arg(long, value_name = "FILE")]
        out: PathBuf,
    },
    /// Run the restore the plan in `--confirm-file` describes, refused when the volume or its
    /// claim moved since.
    #[command(after_help = "Examples:
  permguard restore run --volume /var/lib/permguard --mode dr --confirm-file restore.plan
  permguard restore run --volume ./volume --mode clone --confirm-file restore.plan -o json")]
    Run {
        /// The mode the plan names: a plan of another is refused.
        #[arg(long, value_parser = ["dr", "forensic", "clone"])]
        mode: String,
        /// The plan `restore plan` wrote.
        #[arg(long, value_name = "FILE")]
        confirm_file: Option<PathBuf>,
    },
    /// Replay the security mutations past a `dr` snapshot from the Audit Plane, offline.
    ///
    /// Each space the restore left awaiting takes its trails' records past the snapshot's
    /// `security_seq`, verified by their seals, and its Plane serves once reconciled.
    #[command(
        after_help = "The trails are read at the Audit Plane the Platform Plane names, and at each in its history, with the configured credential (`audit.read` on `plane/audit/*`). A missing number, a fork, a trail not shown to be the snapshot's, or an Audit Plane restored or gone leaves that space `recovery_uncertain`, and the others are still settled; only --accept-risk with --operator settles it, as `risk_accepted`, never as reconciled: what is proved is applied, and past it only the revocations a seal covers, every other number named as not applied. A record no registered type decodes leaves the space not ready, whatever is accepted. Under `regulated` --accept-risk records a plan, which another operator approves with `restore reconcile approve <plan> --operator <name>`. On `postgresql-s3` name the server's configuration with --server-config: the Host's lease is taken as the fence while it runs.

Examples:
  permguard restore reconcile --volume /var/lib/permguard --server-config /etc/permguard/config.yml
  permguard restore reconcile --volume ./volume --keys host-operations.json -o json
  permguard restore reconcile --volume ./volume --accept-risk \"the Audit Plane was lost\" --operator mario
  permguard restore reconcile approve 01a26437-4af8-7cdf-a862-9ef8d58f9abf --volume ./volume --operator lucia
  permguard restore reconcile --server-config /etc/permguard/config.yml",
        args_conflicts_with_subcommands = true
    )]
    Reconcile {
        /// Approve a plan to accept a space's risk, under `regulated`.
        #[command(subcommand)]
        approve: Option<ReconcileAction>,
        /// A `host.operations` key document kept apart from the volume (`host keys bundle export`),
        /// beside the volume's own keys, for seals signed after the snapshot: only the keys a
        /// binding of the Host's identity attests count. Repeated.
        #[arg(long, value_name = "FILE")]
        keys: Vec<PathBuf>,
        /// Settle a space whose completeness cannot be proved as `risk_accepted`, saying why:
        /// recorded with the operator's name and what was found, never shown as reconciled. At
        /// most 512 bytes.
        #[arg(long, value_name = "REASON", requires = "operator")]
        accept_risk: Option<String>,
        /// Who accepts the risk, recorded with it.
        #[arg(long, value_name = "NAME", requires = "accept_risk")]
        operator: Option<String>,
    },
}

/// `permguard restore reconcile …`, offline.
#[derive(Debug, Subcommand)]
pub enum ReconcileAction {
    /// Approve, as a second operator, a plan `--accept-risk` recorded under dual control.
    ///
    /// The space is judged again: one proved by now is reconciled, one still as planned is settled
    /// as `risk_accepted`, both operators recorded, and its next epoch opened.
    #[command(
        after_help = "Under `regulated` accepting the risk of a restore takes `operations.dual_control`: the operator who planned it cannot approve it. A plan whose finding or last number proved is no longer the space's, or of a version that recorded neither, is refused `risk_plan_stale`: plan it again.

Examples:
  permguard restore reconcile approve 01a26437-4af8-7cdf-a862-9ef8d58f9abf --volume ./volume --operator lucia
  permguard restore reconcile approve 01a26437-4af8-7cdf-a862-9ef8d58f9abf --server-config /etc/permguard/config.yml --operator lucia -o json"
    )]
    Approve {
        /// The plan `restore reconcile --accept-risk` answered.
        plan: String,
        /// Who approves it: never the operator who planned it.
        #[arg(long, value_name = "NAME")]
        operator: String,
    },
}

/// `permguard backup …` (TC-3), offline.
#[derive(Debug, Subcommand)]
pub enum BackupVerifyAction {
    /// Check the snapshot at `--volume`, or the database and the bucket `--server-config` names,
    /// against its manifest.
    #[command(
        after_help = "`application_consistent` when every file, row and object is the one the manifest binds, `crash_consistent` (exit 2) when any differs. What a Host wrote of its members at work while the backup was taken is listed as `refreshed` or `started` and is no difference.

Examples:\n  permguard backup verify --volume /mnt/snapshot --manifest manifest.cose --bundle bundle.json --pin sha256:ab12…\n  permguard backup verify --server-config restored.yml --manifest manifest.txt --bundle bundle.json --pin sha256:ab12… -o json"
    )]
    Verify {
        /// The snapshot's manifest: its COSE_Sign1 bytes, or their base64url text as `host backup
        /// prepare` prints them.
        #[arg(long, value_name = "FILE")]
        manifest: PathBuf,
        /// The Host's verification bundle, as `host keys bundle export --resource host` writes
        /// it, kept outside the snapshot.
        #[arg(long, value_name = "FILE")]
        bundle: PathBuf,
        /// The Host identity's fingerprint the operator pinned.
        #[arg(long)]
        pin: String,
    },
}

/// `permguard database …`, offline on the `postgresql-s3` backend a server's configuration names.
#[derive(Debug, Subcommand)]
pub enum DatabaseAction {
    /// Show each owner's tables against this build's versions: applied, missing, changed or newer.
    ///
    /// Exits 2 when an owner's tables are not at this build's version.
    #[command(
        after_help = "Examples:\n  permguard database status --server-config /etc/permguard/server.yaml\n  permguard database status --server-config server.yaml -o json"
    )]
    Status,
    /// Print the statements `database migrate` would run, owner by owner, and change nothing.
    #[command(
        after_help = "Examples:\n  permguard database plan --server-config /etc/permguard/server.yaml\n  permguard database plan --server-config server.yaml -o json"
    )]
    Plan,
    /// Bring every owner's tables to this build's versions, the Host first.
    ///
    /// Run it with the servers stopped, after a backup of the database: the backup's name is
    /// recorded beside each version applied. Nothing is migrated when an owner's tables were
    /// changed, or are newer than this build's.
    #[command(
        after_help = "`--no-backup` is refused above the `development` profile.

Examples:\n  permguard database migrate --server-config /etc/permguard/server.yaml --backup before-0.2.0\n  permguard database migrate --server-config server.yaml --no-backup"
    )]
    Migrate {
        /// The backup of the database taken before this run, recorded beside each version applied.
        #[arg(long, value_name = "NAME", required_unless_present = "no_backup")]
        backup: Option<String>,
        /// Run without a backup: under the `development` profile alone.
        #[arg(long, conflicts_with = "backup")]
        no_backup: bool,
    },
}

/// `permguard migrate …`, offline on a stopped server's `--volume`.
#[derive(Debug, Subcommand)]
pub enum MigrateAction {
    /// Import a stopped server's volume into the `postgresql-s3` backend its configuration names.
    ///
    /// Every store a Control Plane or an Authority Plane keeps, as the volume kept it.
    #[command(
        after_help = "The configuration is the server's on the backend, its working directory the volume. The database must hold nothing: a server never started on it. An import that does not complete leaves the database refused at start; empty its schema and the bucket's prefix, then import again. Under `manual` migrations, the profile's above `development`, bring the database's tables to this build's first: `permguard database migrate`.

Examples:\n  permguard migrate import --volume /var/lib/permguard --server-config /etc/permguard/server.yaml\n  permguard migrate import --volume ./volume --server-config server.yaml -o json"
    )]
    Import,
}

/// `permguard evidence …` (TC-5), under `streams.read` on the ledger.
#[derive(Debug, Subcommand)]
pub enum EvidenceAction {
    /// Print the retained prefix anchors of a ledger's decision and event streams.
    #[command(
        after_help = "Each anchor with the range it covers; a stream type the Host does not serve, and one that does not hold the ledger, are said so. A ledger none of its streams holds, ids that name nothing or are swapped, is `not_found`, exit 64; zones and ledgers are given by id.

Examples:\n  permguard evidence --space permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-01 anchors 0198f3bb-0000-7000-8000-000000000002 0198f3bb-0000-7000-8000-000000000003\n  permguard --host-endpoint https://host.example:5444 evidence anchors 0198f3bb-0000-7000-8000-000000000002 0198f3bb-0000-7000-8000-000000000003 --tenant platform -o json"
    )]
    Anchors {
        /// The zone, by id.
        zone: String,
        /// The ledger, by id.
        ledger: String,
        /// The zone's tenant: `platform` when left out, or an Account ID.
        #[arg(long, value_name = "TENANT")]
        tenant: Option<String>,
    },
    /// Rotate the cursor root of an evidence store on `postgresql-s3`, the servers stopped.
    ///
    /// The issuing root becomes the previous, still accepted, and the next ask mints another; a
    /// second rotation drops the previous, and the offsets issued under it are refused.
    #[command(
        after_help = "An instance reads the roots at its start: stop every instance, rotate, start them. On files the rotation is the operator's move of `CURSOR_KEY` to `CURSOR_KEY.previous` beside the store.

Examples:\n  permguard evidence rotate-cursor-root --store decisions --server-config /etc/permguard/server.yaml\n  permguard evidence rotate-cursor-root --store events --server-config server.yaml -o json"
    )]
    RotateCursorRoot {
        /// The evidence store: `decisions` or `events`.
        #[arg(long, value_parser = ["decisions", "events"])]
        store: String,
    },
}

/// `permguard reclaim …` (TD-2).
#[derive(Debug, Subcommand)]
pub enum ReclaimAction {
    /// One pass, on Kubernetes: drain each removed replica's storage, delete it only on proof.
    ///
    /// Creates the drain Job of each retained claim above the replicas, and deletes a claim only
    /// when its Job printed a drain receipt that verifies under the member's pin the coordinator
    /// holds and the coordinator's frontier acknowledges every stream it names. Prints one JSON
    /// line per claim; `--host-endpoint` names the coordinator's Operations API, `--space` the
    /// Control Plane whose side coordinates the group.
    #[command(
        after_help = "Examples:\n  permguard --host-endpoint https://pg-permguard-control-plane-host:5444 reclaim run --selector app.kubernetes.io/instance=pg,app.kubernetes.io/component=data-plane,permguard.com/group=billing --job-template /etc/permguard-reclaim/job.json\n  permguard --host-endpoint https://coordinator.example:5444 --tls-ca-file ca.crt --credential-cert operator.crt --credential-key operator.key reclaim --space permguard://acme.com/global/eu-west-1/platform/control-plane/main run --namespace permguard --kube-api https://127.0.0.1:6443 --kube-token-file token --kube-ca kube-ca.crt --selector permguard.com/group=billing --job-template job.json"
    )]
    Run(ReclaimRun),
}

/// `permguard reclaim run`'s arguments.
#[derive(Debug, clap::Args)]
pub struct ReclaimRun {
    /// The label selector of the group workloads and their claims.
    #[arg(long)]
    pub selector: String,
    /// The drain Job manifest, JSON, with `__CLAIM__`, `__JOB__` and `__ORDINAL__` to fill in.
    #[arg(long, value_name = "FILE")]
    pub job_template: PathBuf,
    /// The namespace; the ServiceAccount's own when absent.
    #[arg(long)]
    pub namespace: Option<String>,
    /// The Kubernetes API, when not the cluster this runs in.
    #[arg(long, value_name = "URL")]
    pub kube_api: Option<String>,
    /// The bearer token for `--kube-api`.
    #[arg(long, value_name = "FILE")]
    pub kube_token_file: Option<PathBuf>,
    /// The authority `--kube-api` is verified against.
    #[arg(long, value_name = "FILE")]
    pub kube_ca: Option<PathBuf>,
}

/// `permguard gc …` (TC-4).
#[derive(Debug, Subcommand)]
pub enum GcAction {
    /// The Control Plane's object sweep: what no ref, transfer, hold or grace keeps.
    Objects {
        #[command(subcommand)]
        action: GcObjectsAction,
    },
    /// A deleted tenant's data on the Control Plane, leaving its tombstone.
    Tenant {
        #[command(subcommand)]
        action: GcTenantAction,
    },
}

/// `permguard gc tenant …`, under `gc.manage` on `plane/control/tenant/<tenant>/*`: the last step
/// of deleting a tenant on a Control Plane; toward the Authority Plane's space, under `gc.manage`
/// on `plane/authority/tenant/<tenant>`, its tokens revoked and its identities deleted.
#[derive(Debug, Subcommand)]
pub enum GcTenantAction {
    /// Plan the deletion, changing nothing, and write the plan to a new owner-only file.
    #[command(
        after_help = "It prints what the deletion removes. Refused deletion_incomplete unless the tenant is fenced deleting, its fence in force, every participant replica cleaned or excluded (tenants fence status), and it holds no zone and no hold; the fixed tenant platform is never deleted (invalid_argument).

Examples:\n  permguard gc tenant plan --tenant 2000000000000077 --out tenant.plan\n  permguard gc tenant plan --tenant 2000000000000077 --out tenant.plan -o json"
    )]
    Plan {
        /// The tenant, an Account ID.
        #[arg(long)]
        tenant: String,
        /// A new owner-only file that receives the plan.
        #[arg(long, value_name = "FILE")]
        out: PathBuf,
    },
    /// Delete the tenant: its tombstone first, then its data, and print what was removed.
    #[command(
        after_help = "Every condition of the plan is checked again in the catalog's own transaction; the tombstone refuses every zone created under the tenant from then (tenant_deleted).

Examples:\n  permguard gc tenant run --confirm-file tenant.plan\n  permguard gc tenant run --confirm-file tenant.plan -o json"
    )]
    Run {
        /// The plan file `plan` wrote.
        #[arg(long, value_name = "FILE")]
        confirm_file: PathBuf,
    },
}

/// `permguard gc objects …`, under `gc.manage` on the Control Plane, a zone or a ledger of it.
#[derive(Debug, Subcommand)]
pub enum GcObjectsAction {
    /// Plan the sweep, changing nothing, and write the plan to a new owner-only file.
    #[command(
        after_help = "It prints the candidates, their bytes, and what is kept and why.

Examples:\n  permguard gc objects plan --out gc.plan\n  permguard gc objects plan --zone 0198f3bb-0000-7000-8000-000000000002 --out gc.plan -o json"
    )]
    Plan {
        /// The tenant of `--zone`: `platform` when left out, or an Account ID.
        #[arg(long, value_name = "TENANT", requires = "zone")]
        tenant: Option<String>,
        /// Only this zone, by id, as `zones list` prints it.
        #[arg(long, alias = "zone-id")]
        zone: Option<String>,
        /// Only this ledger of the zone, by id.
        #[arg(long, requires = "zone")]
        ledger: Option<String>,
        /// A new owner-only file that receives the plan.
        #[arg(long, value_name = "FILE")]
        out: PathBuf,
    },
    /// Run the planned sweep and print what was removed, kept and why, and the receipt.
    #[command(
        after_help = "The sweep is bounded, serialized with the background pass, and audited even when it removes nothing.

Examples:\n  permguard gc objects run --confirm-file gc.plan\n  permguard gc objects run --confirm-file gc.plan -o json"
    )]
    Run {
        /// The plan file `plan` wrote.
        #[arg(long, value_name = "FILE")]
        confirm_file: PathBuf,
    },
}

/// `permguard host backup …` (TC-3), through the Operations API.
#[derive(Debug, Subcommand)]
pub enum HostBackupAction {
    /// Prepare an application-consistent backup and print its signed manifest.
    #[command(
        after_help = "Mutations stop and the volume is flushed; the snapshot token is written to a new owner-only file.

Examples:\n  permguard host backup prepare --token-out backup.token\n  permguard --host-endpoint grpcs://host.example:9443 host backup prepare --token-out backup.token -o json"
    )]
    Prepare {
        /// Where the token is written: a new file, readable by its owner only.
        #[arg(long, value_name = "FILE")]
        token_out: PathBuf,
    },
    /// Record the storage driver's snapshot of a prepared backup, and resume mutations.
    #[command(
        after_help = "Examples:\n  permguard host backup finalize --backup-token-file backup.token --snapshot-id snap-2026-10-25\n  permguard host backup finalize --backup-token-file backup.token --snapshot-id snap-1 -o json"
    )]
    Finalize {
        /// The token file `prepare` wrote. Not `--token-file`, the bearer the command line
        /// authenticates with.
        #[arg(long, value_name = "FILE")]
        backup_token_file: PathBuf,
        /// The storage driver's id of the snapshot it took.
        #[arg(long)]
        snapshot_id: String,
    },
    /// Abort a prepared backup, and resume mutations.
    #[command(
        after_help = "Examples:\n  permguard host backup abort --backup-token-file backup.token\n  permguard host backup abort --backup-token-file backup.token -o json"
    )]
    Abort {
        /// The token file `prepare` wrote. Not `--token-file`, the bearer the command line
        /// authenticates with.
        #[arg(long, value_name = "FILE")]
        backup_token_file: PathBuf,
    },
    /// List the backups this Host knows, each with its manifest.
    #[command(
        after_help = "Examples:\n  permguard host backup list\n  permguard host backup list -o json"
    )]
    List,
}

/// `permguard authority …`: the Authority Plane's Identity Sources, identities and permissions,
/// its tokens, revocations and plans.
#[derive(Debug, Subcommand)]
pub enum AuthorityAction {
    /// The Identity Sources of a tenant: list, get, create, update, disable, enable, retire,
    /// export, apply.
    IdentitySources {
        #[command(subcommand)]
        action: IdentitySourcesAction,
    },
    /// The identities of a tenant, their state and the permissions attached to each, exported and
    /// applied.
    Identities {
        #[command(subcommand)]
        action: IdentitiesAction,
    },
    /// The permission catalogue, read-only: list, get, and who holds a permission.
    Permissions {
        #[command(subcommand)]
        action: PermissionsAction,
    },
    /// Who the token toward a destination names, and the permissions of the caller's own identity
    /// behind it.
    #[command(
        after_help = "Reads the caller's own identity, its permissions toward the destination.\n\nExamples:\n  permguard authority whoami\n  permguard authority whoami --resource permguard://acme.com/global/eu-west-1/platform/control-plane/billing -o json"
    )]
    Whoami {
        /// The destination's identifier, a Plane's or a Host's; the Authority Plane when absent.
        #[arg(long, value_name = "IDENTIFIER")]
        resource: Option<String>,
    },
    /// The changes `operations.dual_control` holds, read and approved by a second principal.
    Plans {
        #[command(subcommand)]
        action: AuthorityPlansAction,
    },
    /// Obtain, forget or revoke the configured client's token.
    #[command(
        args_conflicts_with_subcommands = true,
        subcommand_negates_reqs = true,
        after_help = "A new token is written to a new file only its owner reads.

Examples:\n  permguard authority token --out ~/.permguard/cli/token\n  permguard authority token --resource permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-01 --lifetime 600 --out token.jwt\n  permguard authority token forget\n  permguard authority token revoke"
    )]
    Token {
        #[command(subcommand)]
        action: Option<TokenAction>,
        /// The destination's identifier, a Plane's or a Host's; the Authority Plane when absent.
        #[arg(long, value_name = "IDENTIFIER")]
        resource: Option<String>,
        /// Seconds, within the profile's maximum; an hour when absent.
        #[arg(long, value_name = "SECONDS")]
        lifetime: Option<u64>,
        /// The new file the token is written to.
        #[arg(long, value_name = "FILE", required = true)]
        out: Option<PathBuf>,
    },
    /// The tokens issued: list and revoke.
    Tokens {
        #[command(subcommand)]
        action: TokensAction,
    },
    /// The Hosts revoked and the keys denied: list them, and revoke a compromised Host.
    Revocations {
        #[command(subcommand)]
        action: RevocationsAction,
    },
    /// Apply the bootstrap bundle offline, every replica stopped, the first administrator among it.
    ///
    /// The Identity Sources and identities a cluster needs itself; run again, the recovery of a
    /// lost administrator.
    #[cfg(feature = "authority-plane")]
    #[command(
        after_help = "The bundle is the file the chart renders, in the format `identity-sources apply` and `identities apply` read: `version: 1`, `tenant: platform`, its `identity_sources`, each of type `administration`, and its `identities` with their permissions, each in an identity pool of type `administration`. At least one administrator, a person of type `administration` given `authority-admin@plane/authority`, proved by an `x509` source of the bundle with the certificate its subject names.

Examples:\n  permguard authority bootstrap --volume /var/lib/permguard --server-config /etc/permguard/config.yml --file bootstrap.yaml\n  permguard authority bootstrap --server-config /etc/permguard/authority-plane.yml --file bootstrap.yaml -o json"
    )]
    Bootstrap {
        /// The stopped server's configuration: beside --volume, what the Authority Plane's
        /// credential and `platform.anchor` are read from; on `postgresql-s3`, in place of --volume.
        #[arg(long, value_name = "FILE")]
        server_config: Option<PathBuf>,
        /// The bootstrap bundle.
        #[arg(long, value_name = "FILE")]
        file: PathBuf,
    },
}

/// `permguard authority identity-sources …`: the Identity Sources of one tenant, each named by its
/// name alone; `platform`'s of type `administration` or `application`.
#[derive(Debug, Subcommand)]
pub enum IdentitySourcesAction {
    /// The Identity Sources of a tenant, or of every tenant the caller manages, by tenant.
    #[command(
        after_help = "Without --type, `platform`'s of both types the caller manages.\n\nExamples:\n  permguard authority identity-sources list\n  permguard authority identity-sources list --type application -o json\n  permguard authority identity-sources list --tenant 2000000000000077"
    )]
    List {
        /// Only this tenant's sources: `platform` or an Account ID.
        #[arg(long)]
        tenant: Option<String>,
        /// Only `platform`'s sources of this type; refused for another tenant's, which carry none.
        #[arg(long = "type", value_name = "TYPE", value_parser = TYPES)]
        tenant_type: Option<String>,
    },
    /// One Identity Source, with its tenant's revision.
    #[command(
        after_help = "Examples:\n  permguard authority identity-sources get acme-ca --type administration\n  permguard authority identity-sources get corp-idp --type application -o json\n  permguard authority identity-sources get tenant-ca --tenant 2000000000000077"
    )]
    Get {
        /// The source's name.
        name: String,
        #[command(flatten)]
        of: SourcesOf,
    },
    /// Create an Identity Source from a file whose certificate, CRL and first bundle files are
    /// sent.
    #[command(
        after_help = "A source of `platform` takes its type, `administration` or `application`, for good: one of type `administration` vouches for an identity of either type, a Host and a Plane, one of type `application` only for an identity of type `application`. A source of an Account ID tenant takes none.

Examples:\n  permguard authority identity-sources create --file acme-ca.yml --type administration\n  permguard authority identity-sources create --file corp-idp.yml --type application -o json\n  permguard authority identity-sources create --file tenant-ca.yml --tenant 2000000000000077"
    )]
    Create {
        /// The source: `name`, `kind` and its kind's settings; `anchor: { file }`, each `crl`'s
        /// `{ file }` and `bundle.initial` name files read and sent.
        #[arg(long, value_name = "FILE")]
        file: PathBuf,
        #[command(flatten)]
        of: SourcesOf,
        /// The tenant's revision the change is made against.
        #[arg(long)]
        expected_revision: Option<u64>,
        #[command(flatten)]
        plan: PlanArgs,
    },
    /// Replace an Identity Source's settings from a file, as `create` reads it.
    #[command(
        after_help = "Its type never changes: a source of another type than --type is refused.

Examples:\n  permguard authority identity-sources update --file acme-ca.yml --type administration --expected-revision 6\n  permguard authority identity-sources update --file corp-idp.yml --type application -o json"
    )]
    Update {
        /// The source, as `create` reads it.
        #[arg(long, value_name = "FILE")]
        file: PathBuf,
        #[command(flatten)]
        of: SourcesOf,
        /// The tenant's revision the change is made against.
        #[arg(long)]
        expected_revision: Option<u64>,
        #[command(flatten)]
        plan: PlanArgs,
    },
    /// Disable an Identity Source: it proves nothing, and the identities that admit it keep it.
    #[command(
        after_help = "Examples:\n  permguard authority identity-sources disable acme-ca --type administration\n  permguard authority identity-sources disable corp-idp --type application --expected-revision 7 -o json"
    )]
    Disable {
        /// The source's name.
        name: String,
        #[command(flatten)]
        of: SourcesOf,
        /// The tenant's revision the change is made against.
        #[arg(long)]
        expected_revision: Option<u64>,
        #[command(flatten)]
        plan: PlanArgs,
    },
    /// Make a disabled Identity Source active again.
    #[command(
        after_help = "Examples:\n  permguard authority identity-sources enable acme-ca --type administration\n  permguard authority identity-sources enable corp-idp --type application --expected-revision 8 -o json"
    )]
    Enable {
        /// The source's name.
        name: String,
        #[command(flatten)]
        of: SourcesOf,
        /// The tenant's revision the change is made against.
        #[arg(long)]
        expected_revision: Option<u64>,
        #[command(flatten)]
        plan: PlanArgs,
    },
    /// Retire an Identity Source for good: its tenant never uses its name again.
    #[command(
        after_help = "Examples:\n  permguard authority identity-sources retire legacy-ca --type administration\n  permguard authority identity-sources retire legacy-ca --type administration -o json"
    )]
    Retire {
        /// The source's name.
        name: String,
        #[command(flatten)]
        of: SourcesOf,
        /// The tenant's revision the change is made against.
        #[arg(long)]
        expected_revision: Option<u64>,
        #[command(flatten)]
        plan: PlanArgs,
    },
    /// Write a tenant's Identity Sources, their certificates whole, to a new file: `platform`'s
    /// of one type.
    #[command(
        after_help = "Examples:\n  permguard authority identity-sources export --type administration --out administration-sources.yaml\n  permguard authority identity-sources export --type application --out application-sources.yaml -o json\n  permguard authority identity-sources export --tenant 2000000000000077 --out tenant-sources.yaml"
    )]
    Export {
        /// The new file the sources are written to.
        #[arg(long, value_name = "FILE")]
        out: PathBuf,
        #[command(flatten)]
        of: SourcesOf,
    },
    /// Set every Identity Source of an exported file, of one type, against its revision.
    #[command(
        after_help = "A file of `platform` holds the sources of the type --type names, and states it: `type` in an exported file, each source's `type` in the bootstrap bundle. --prune retires only sources of that type.

Examples:\n  permguard authority identity-sources apply --type administration --file administration-sources.yaml --dry-run\n  permguard authority identity-sources apply --type administration --file administration-sources.yaml --prune"
    )]
    Apply {
        /// The file `export` wrote, or the bootstrap bundle, whose `identity_sources` it reads.
        #[arg(long, value_name = "FILE")]
        file: PathBuf,
        #[command(flatten)]
        of: SourcesOf,
        /// Retire, never delete, a source of the tenant, of that type, the file lacks.
        #[arg(long)]
        prune: bool,
        /// Answer what would change, changing nothing.
        #[arg(long)]
        dry_run: bool,
        #[command(flatten)]
        plan: PlanArgs,
    },
}

/// Which Identity Sources a command acts on: a tenant's, and for `platform` those of one type
/// (`req1-iam-community.md` CLI, Identity Sources).
#[derive(Debug, Clone, clap::Args)]
pub struct SourcesOf {
    /// The sources' tenant: `platform` when left out, or an Account ID.
    #[arg(long, default_value = PLATFORM)]
    pub tenant: String,
    /// The sources' type, `administration` or `application`: required for `platform`, whose
    /// sources each carry one, refused for an Account ID tenant, whose sources carry none.
    #[arg(long = "type", value_name = "TYPE", value_parser = TYPES)]
    pub tenant_type: Option<String>,
}

/// `permguard authority identities …`: the identities of one tenant.
#[derive(Debug, Subcommand)]
pub enum IdentitiesAction {
    /// The identities of a tenant, or of every tenant the caller manages, by tenant, each with
    /// its tenant's revision.
    #[command(
        after_help = "Examples:\n  permguard authority identities list\n  permguard authority identities list --tenant platform --identifier permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-01 -o json"
    )]
    List {
        /// Only this tenant's identities: `platform` or an Account ID.
        #[arg(long)]
        tenant: Option<String>,
        /// An identifier: the identities that cover it, longest first, the one that applies marked.
        #[arg(long, value_name = "IDENTIFIER")]
        identifier: Option<String>,
        /// Only the identities that admit this source.
        #[arg(long, value_name = "SOURCE")]
        source: Option<String>,
    },
    /// One identity, with its permissions.
    #[command(
        after_help = "Examples:\n  permguard authority identities get mario\n  permguard authority identities get hosts -o json"
    )]
    Get {
        /// The identity's name.
        name: String,
        /// The identity's tenant: `platform` when left out, or an Account ID.
        #[arg(long, default_value = PLATFORM)]
        tenant: String,
    },
    /// Create an identity, exact by its subject or a prefix, with no credential made for it.
    #[command(
        after_help = "An identity of an identity pool, a person, a workload or an application, takes its type, `administration` or `application`, never changed; a Host's or a Plane's takes none.

Examples:\n  permguard authority identities create mario --type administration --source acme-ca --subject permguard://acme.com/global/eu-west-1/platform/identity-pool/default/identity/mario\n  permguard authority identities create lucia --type application --source acme-ca --subject permguard://acme.com/global/eu-west-1/platform/identity-pool/default/identity/lucia\n  permguard authority identities create hosts --source acme-ca --source acme-spire --identifier permguard://acme.com/global/eu-west-1/platform/host/"
    )]
    Create {
        /// The identity's name: lower case letters, digits and `-`, unique within its tenant.
        name: String,
        /// The identity's tenant: `platform` when left out, or an Account ID.
        #[arg(long, default_value = PLATFORM)]
        tenant: String,
        /// Its type, `administration` or `application`: required for an identity in an identity
        /// pool, exact or a prefix, refused for a Host's or a Plane's.
        #[arg(long = "type", value_name = "TYPE", value_parser = TYPES)]
        tenant_type: Option<String>,
        /// A source it admits: its tenant's by its name, or one of `platform`'s by its identifier,
        /// `…/platform/identity-pool/default/identity-source/<name>`; repeat for a prefix
        /// identity's sources.
        #[arg(long = "source", value_name = "SOURCE", required = true)]
        sources: Vec<String>,
        /// An exact identity's subject: a SAN URI or DNS name, a SPIFFE ID, or an `oidc` claim's
        /// value, which its source maps to its Permguard ID.
        #[arg(long, conflicts_with = "identifier")]
        subject: Option<String>,
        /// A prefix identity's prefix, ending with `/`.
        #[arg(long, value_name = "PREFIX", required_unless_present = "subject")]
        identifier: Option<String>,
        /// What the identity is for, in a few words.
        #[arg(long, default_value = "")]
        description: String,
    },
    /// Change an identity's description, or the sources a prefix identity admits.
    #[command(
        after_help = "Examples:\n  permguard authority identities update hosts --source acme-ca --source acme-spire\n  permguard authority identities update mario --description \"the administrator\" -o json"
    )]
    Update {
        /// The identity's name.
        name: String,
        /// The identity's tenant: `platform` when left out, or an Account ID.
        #[arg(long, default_value = PLATFORM)]
        tenant: String,
        /// Its new description.
        #[arg(long)]
        description: Option<String>,
        /// The sources a prefix identity admits, in place of those it admitted, each named as
        /// `create` names it.
        #[arg(long = "source", value_name = "SOURCE")]
        sources: Vec<String>,
        /// The tenant's revision the change is made against.
        #[arg(long)]
        expected_revision: Option<u64>,
    },
    /// Suspend an identity: it obtains no token, and every token it holds is revoked.
    #[command(
        after_help = "Examples:\n  permguard authority identities suspend billing\n  permguard authority identities suspend billing -o json"
    )]
    Suspend {
        /// The identity's name.
        name: String,
        /// The identity's tenant: `platform` when left out, or an Account ID.
        #[arg(long, default_value = PLATFORM)]
        tenant: String,
        /// The tenant's revision the change is made against.
        #[arg(long)]
        expected_revision: Option<u64>,
    },
    /// Resume a suspended identity.
    #[command(
        after_help = "Examples:\n  permguard authority identities resume billing\n  permguard authority identities resume billing -o json"
    )]
    Resume {
        /// The identity's name.
        name: String,
        /// The identity's tenant: `platform` when left out, or an Account ID.
        #[arg(long, default_value = PLATFORM)]
        tenant: String,
        /// The tenant's revision the change is made against.
        #[arg(long)]
        expected_revision: Option<u64>,
    },
    /// Delete an identity and its permissions, every token of it revoked, printing what applies
    /// after it.
    #[command(
        after_help = "Examples:\n  permguard authority identities delete billing\n  permguard authority identities delete invoices --allow-widen"
    )]
    Delete {
        /// The identity's name.
        name: String,
        /// The identity's tenant: `platform` when left out, or an Account ID.
        #[arg(long, default_value = PLATFORM)]
        tenant: String,
        /// The tenant's revision the change is made against.
        #[arg(long)]
        expected_revision: Option<u64>,
        /// Apply a removal that lets a shorter identity give what the removed one did not.
        #[arg(long)]
        allow_widen: bool,
    },
    /// Which destination of an identity covers a resource, and what a token would carry.
    #[command(
        after_help = "Examples:\n  permguard authority identities explain orders --resource permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-01\n  permguard authority identities explain lucia --resource permguard://acme.com/global/eu-west-1/platform/control-plane/billing -o json"
    )]
    Explain {
        /// The identity's name.
        name: String,
        /// The identity's tenant: `platform` when left out, or an Account ID.
        #[arg(long, default_value = PLATFORM)]
        tenant: String,
        /// The destination asked.
        #[arg(long, value_name = "DESTINATION")]
        resource: String,
    },
    /// The permissions attached to an identity: list, attach, detach.
    Permissions {
        #[command(subcommand)]
        action: IdentityPermissionsAction,
    },
    /// Write a tenant's identities, with its revision, to a new file.
    #[command(
        after_help = "Examples:\n  permguard authority identities export --out platform-identities.yaml\n  permguard authority identities export --tenant 2000000000000077 --out tenant-identities.yaml -o json"
    )]
    Export {
        /// The new file the identities are written to.
        #[arg(long, value_name = "FILE")]
        out: PathBuf,
        /// The tenant whose identities are written: `platform` when left out, or an Account ID.
        #[arg(long, default_value = PLATFORM)]
        tenant: String,
    },
    /// Apply a file `export` wrote, in one change, against its revision.
    #[command(
        after_help = "Examples:\n  permguard authority identities apply --file platform-identities.yaml --prune --dry-run\n  permguard authority identities apply --file platform-identities.yaml --allow-widen"
    )]
    Apply {
        /// The file `export` wrote, or the bootstrap bundle, whose `identities` it reads.
        #[arg(long, value_name = "FILE")]
        file: PathBuf,
        /// The tenant the file is of: `platform` when left out, or an Account ID.
        #[arg(long, default_value = PLATFORM)]
        tenant: String,
        /// Remove an identity of the tenant the file lacks.
        #[arg(long)]
        prune: bool,
        /// Print the difference and apply nothing.
        #[arg(long)]
        dry_run: bool,
        /// Apply a removal that widens what another identity gives.
        #[arg(long)]
        allow_widen: bool,
    },
}

/// `permguard authority identities permissions …`: the permissions attached to one identity.
#[derive(Debug, Subcommand)]
pub enum IdentityPermissionsAction {
    /// An identity's assignments by destination, each with its id.
    #[command(
        after_help = "Examples:\n  permguard authority identities permissions list mario\n  permguard authority identities permissions list billing -o json"
    )]
    List {
        /// The identity's name.
        name: String,
        /// The identity's tenant: `platform` when left out, or an Account ID.
        #[arg(long, default_value = PLATFORM)]
        tenant: String,
    },
    /// Attach permissions toward a destination, beside those the identity holds.
    #[command(
        after_help = "A moved Data Plane gets its new Control Plane only through a barrier: --barrier stopped, every replica stopped, or --barrier expired --expire-after <duration> [--max-session <duration>]. Under `operations.dual_control` `--barrier stopped` takes --plan, which another principal approved (`permguard authority plans approve`).

Examples:\n  permguard authority identities permissions attach billing --resource permguard://acme.com/global/eu-west-1/platform/data-plane/ --permission \"evaluator@plane/data/tenant/platform/profile/native/*\"\n  permguard authority identities permissions attach billing-dp-01 --resource permguard://acme.com/global/eu-west-1/platform/control-plane/payments --permission \"data-plane-member@plane/control/tenant/platform/profile/native/zone/<zone id>/*\" --barrier expired --expire-after 1h"
    )]
    Attach {
        /// The identity's name.
        name: String,
        /// The identity's tenant: `platform` when left out, or an Account ID.
        #[arg(long, default_value = PLATFORM)]
        tenant: String,
        /// The destination: a Plane's or a Host's identifier, or a prefix of them.
        #[arg(long, value_name = "DESTINATION")]
        resource: String,
        /// `<permission>@<selector>`, one permission each; repeat for each.
        #[arg(
            long = "permission",
            value_name = "PERMISSION@SELECTOR",
            required = true
        )]
        assignments: Vec<String>,
        /// The tenant's revision the change is made against.
        #[arg(long)]
        expected_revision: Option<u64>,
        /// For a moved Data Plane: `stopped` or `expired`.
        #[arg(long, value_parser = ["stopped", "expired"])]
        barrier: Option<String>,
        /// With `--barrier expired`: the Data Plane's `dataPlane.mirrors.expire_after`, a duration
        /// such as 90s, 30m or 1h, or seconds.
        #[arg(long, value_name = "DURATION", requires = "barrier", value_parser = duration)]
        expire_after: Option<std::time::Duration>,
        /// With `--barrier expired`: the longest session lease of its memberships at the old
        /// Control Plane, a duration; an hour when absent.
        #[arg(long, value_name = "DURATION", requires = "barrier", value_parser = duration)]
        max_session: Option<std::time::Duration>,
        #[command(flatten)]
        plan: PlanArgs,
    },
    /// Detach one assignment by its id, or every assignment toward a destination, printing what
    /// applies after it.
    #[command(
        after_help = "Examples:\n  permguard authority identities permissions detach billing 0198f2aa-0000-7000-8000-000000000001\n  permguard authority identities permissions detach billing-dp-01 --resource permguard://acme.com/global/eu-west-1/platform/control-plane/billing --allow-widen"
    )]
    Detach {
        /// The identity's name.
        name: String,
        /// One assignment, by the id `permissions list` shows.
        #[arg(
            value_name = "ASSIGNMENT-ID",
            required_unless_present = "resource",
            conflicts_with = "resource"
        )]
        assignment: Option<String>,
        /// The identity's tenant: `platform` when left out, or an Account ID.
        #[arg(long, default_value = PLATFORM)]
        tenant: String,
        /// Every assignment toward this destination.
        #[arg(long, value_name = "DESTINATION")]
        resource: Option<String>,
        /// The tenant's revision the change is made against.
        #[arg(long)]
        expected_revision: Option<u64>,
        /// Apply a removal that lets a shorter identity give what the removed assignments did not.
        #[arg(long)]
        allow_widen: bool,
    },
}

/// `permguard authority permissions …`: the permission catalogue.
#[derive(Debug, Subcommand)]
pub enum PermissionsAction {
    /// Every permission of the catalogue, with its class and operations.
    #[command(
        after_help = "Examples:\n  permguard authority permissions list\n  permguard authority permissions list -o json"
    )]
    List,
    /// One permission.
    #[command(
        after_help = "Examples:\n  permguard authority permissions get ledger-manager\n  permguard authority permissions get authority-admin -o json"
    )]
    Get {
        /// The permission's name.
        permission: String,
    },
    /// The identities whose assignments name a permission, of the tenants the caller manages.
    #[command(
        after_help = "Examples:\n  permguard authority permissions holders authority-admin\n  permguard authority permissions holders evaluator --tenant platform -o json"
    )]
    Holders {
        /// The permission's name.
        permission: String,
        /// Only this tenant's identities: `platform` or an Account ID.
        #[arg(long)]
        tenant: Option<String>,
    },
}

/// The plan of a change `operations.dual_control` holds (`regulated`): asked without one, the
/// change is planned and refused, naming the plan another principal approves.
#[derive(Debug, Clone, Default, clap::Args)]
pub struct PlanArgs {
    /// The plan another principal approved for this very change (`permguard authority plans
    /// approve <plan>`).
    #[arg(long, value_name = "PLAN")]
    pub plan: Option<String>,
}

/// `permguard authority plans …`: the changes `operations.dual_control` holds.
#[derive(Debug, Subcommand)]
pub enum AuthorityPlansAction {
    /// One plan: the change it holds, its planner and its approvals.
    #[command(
        after_help = "Examples:\n  permguard authority plans get 0198f2aa00007000800000000000004a\n  permguard authority plans get 0198f2aa00007000800000000000004a -o json"
    )]
    Get {
        /// The plan, as the refusal `plan_approvals_missing` named it.
        plan: String,
    },
    /// Approve a plan: the caller is a principal other than its planner, holding the change's
    /// operation on its owner.
    #[command(
        after_help = "Examples:\n  permguard authority plans approve 0198f2aa00007000800000000000004a\n  permguard authority plans approve 0198f2aa00007000800000000000004a -o json"
    )]
    Approve {
        /// The plan, as the refusal `plan_approvals_missing` named it.
        plan: String,
    },
}

/// `permguard authority token …`: the configured client's kept token.
#[derive(Debug, Subcommand)]
pub enum TokenAction {
    /// Drop the client's kept token: it stays valid until it expires, and the next command
    /// obtains another.
    #[command(
        after_help = "Examples:\n  permguard authority token forget\n  permguard authority token forget -o json"
    )]
    Forget,
    /// Revoke the token in use on every Plane, and drop it.
    #[command(
        after_help = "The token is `--token-file`'s or the client's kept one, and the next command obtains another. A bearer may always revoke its own token.

Examples:\n  permguard authority token revoke\n  permguard authority token revoke --token-file token.jwt -o json"
    )]
    Revoke,
}

/// `permguard authority tokens …`.
#[derive(Debug, Subcommand)]
pub enum TokensAction {
    /// The tokens issued, never a token.
    #[command(
        after_help = "Examples:\n  permguard authority tokens list --identity billing\n  permguard authority tokens list --status invalid -o json"
    )]
    List {
        /// Only the tokens of this identity, those whose `sub` it is the longest match for.
        #[arg(long)]
        identity: Option<String>,
        /// The identity's tenant: `platform` when left out, or an Account ID.
        #[arg(long, requires = "identity")]
        tenant: Option<String>,
        /// Only the tokens in this status: `valid` or `invalid`.
        #[arg(long)]
        status: Option<String>,
    },
    /// Revoke a token: `INVALID` in its status list, refused everywhere at the next refresh.
    #[command(
        after_help = "Examples:\n  permguard authority tokens revoke 0198f2aa-0000-7000-8000-000000000001\n  permguard authority tokens revoke 0198f2aa-0000-7000-8000-000000000001 -o json"
    )]
    Revoke {
        /// The token's `jti`.
        jti: String,
    },
}

/// `permguard authority revocations …`.
#[derive(Debug, Subcommand)]
pub enum RevocationsAction {
    /// The Hosts revoked and the keys denied, each with its cause and when.
    #[command(
        after_help = "A key is denied by the CRL of an Identity Source, or reported by a Plane that held the registrations of a Host revoked.\n\nExamples:\n  permguard authority revocations list\n  permguard authority revocations list -o json"
    )]
    List,
    /// Revoke a compromised Host: its tokens revoked, and none for it again.
    #[command(
        after_help = "Nothing undoes it, and it asks no confirmation: a Host revoked never gets a token again. The Planes that hold its registrations refuse every key it registered and report them, and they are denied too. A Host revoked already is answered as such and changes nothing: after a lost answer, run it again.\n\nExamples:\n  permguard authority revocations revoke-host permguard://acme.com/global/eu-west-1/platform/host/01a26437-4af8-7cdf-a862-9ef8d58f9abf\n  permguard authority revocations revoke-host permguard://acme.com/global/eu-west-1/platform/host/01a26437-4af8-7cdf-a862-9ef8d58f9abf -o json"
    )]
    RevokeHost {
        /// The Host's identifier, `…/host/<host_id>`.
        identifier: String,
    },
    /// Write the revoked Hosts to a new file, for another Authority Plane.
    #[command(
        after_help = "For an Authority Plane that starts with new state: until `apply` revokes them there, it gives a token to every Host this one revoked. A Host revoked after the export is not in the file, so export as the last thing before this Authority Plane stops.

The keys denied are not in the file, and a warning says how many there are. A Control or Audit Plane that kept its state reports the keys of those Hosts again by itself. Where that state is new too, and for a key a CRL had denied, revoke the certificates at their CA.

It asks `tokens.read` on `plane/authority`.

Examples:\n  permguard authority revocations export --out revoked-hosts.yaml\n  permguard authority revocations export --out revoked-hosts.yaml -o json"
    )]
    Export {
        /// The new file the revoked Hosts are written to.
        #[arg(long, value_name = "FILE")]
        out: PathBuf,
    },
    /// Revoke every Host of an exported file that is not revoked already.
    #[command(
        after_help = "Nothing undoes it, and it asks no confirmation. The file is of an Authority Plane of the same trust domain and partition: one of another, or one that is not whole, is refused before anything is revoked. A Host revoked already is counted and is no failure, so a run that stopped is completed by running it again. It exits 2 when a Host of the file is refused; `-o json` names every Host.

It asks `tokens.read` and `tokens.revoke` on `plane/authority`, and with --dry-run `tokens.read` alone.

Examples:\n  permguard authority revocations apply --file revoked-hosts.yaml --dry-run\n  permguard authority revocations apply --file revoked-hosts.yaml\n  permguard authority revocations apply --file revoked-hosts.yaml -o json"
    )]
    Apply {
        /// The file `export` wrote.
        #[arg(long, value_name = "FILE")]
        file: PathBuf,
        /// Say how many Hosts it would revoke, revoking none.
        #[arg(long)]
        dry_run: bool,
    },
}

/// `permguard host grants …`: the offline recovery principal.
#[derive(Debug, Subcommand)]
pub enum HostGrantsAction {
    /// Commit the Host's one recovery principal, by the SHA-256 fingerprint of its certificate.
    #[command(
        after_help = "It holds the per-Host operations on its own Operations API, presented by that certificate. Written once: a second bootstrap naming the same fingerprint is the first, one naming another is refused.

On the postgresql-s3 backend the stopped server's configuration names where it is, in place of a volume: --server-config <file>.

Examples:\n  permguard host grants bootstrap --volume /var/lib/permguard --fingerprint sha256:ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12\n  permguard host grants bootstrap --volume ./volume --fingerprint ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12 -o json\n  permguard host grants bootstrap --server-config /etc/permguard/control-plane.yml --fingerprint sha256:ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12"
    )]
    Bootstrap {
        /// The certificate fingerprint, 64 hex characters, optionally prefixed `sha256:`.
        #[arg(long)]
        fingerprint: String,
    },
}

/// `permguard audit …` (`req1-iam-community.md` Audit reads).
#[derive(Debug, Subcommand)]
pub enum AuditPlaneAction {
    /// The tenant's trails: Host, space, class, resource, digest, last sequence and checkpoint.
    #[command(
        after_help = "The platform's own records, the Host's and a Plane's, are `platform`'s.\n\nExamples:\n  permguard audit trails\n  permguard audit trails --tenant 2000000000000077 -o json"
    )]
    Trails {
        /// The tenant: `platform` when left out, or an Account ID.
        #[arg(long, default_value = PLATFORM)]
        tenant: String,
        /// The page after the one that answered this token.
        #[arg(long)]
        page_token: Option<String>,
    },
    /// One page of a trail, in order.
    ///
    /// `--zone` keeps the records that name it, a view that does not verify alone.
    #[command(
        after_help = "Examples:\n  permguard audit records --trail sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n  permguard audit records --tenant 2000000000000077 --trail sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef --from 1797096425 --limit 100"
    )]
    Records {
        /// The tenant: `platform` when left out, or an Account ID.
        #[arg(long, default_value = PLATFORM)]
        tenant: String,
        /// The trail's digest, as `audit trails` gives it.
        #[arg(long)]
        trail: String,
        /// Only the records that name this zone, by its id: a view that does not verify alone.
        #[arg(long, alias = "zone-id")]
        zone: Option<String>,
        /// The earliest record time, seconds since the epoch, inclusive.
        #[arg(long)]
        from: Option<u64>,
        /// The latest record time, seconds since the epoch, inclusive.
        #[arg(long)]
        to: Option<u64>,
        /// Where the page starts, as the page before answered it.
        #[arg(long)]
        cursor: Option<String>,
        /// Records a page carries: 1 to 1000, 100 when left out.
        #[arg(long)]
        limit: Option<u32>,
    },
    /// The whole trail with its checkpoints, which verifies on its own, written to a file.
    #[command(
        after_help = "Examples:\n  permguard audit export --tenant 2000000000000077 --trail sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef --out trail.json\n  permguard audit export --trail sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef --out host-trail.json"
    )]
    Export {
        /// The tenant: `platform` when left out, or an Account ID.
        #[arg(long, default_value = PLATFORM)]
        tenant: String,
        /// The trail's digest, as `audit trails` gives it.
        #[arg(long)]
        trail: String,
        /// The file the export is written to; it must not exist.
        #[arg(long)]
        out: PathBuf,
    },
    /// The records of every trail of the tenant that match, by time, then trail and sequence.
    #[command(
        after_help = "Examples:\n  permguard audit query --zone 0198f2aa-0000-7000-8000-000000000010 --from 1797096425\n  permguard audit query --tenant 2000000000000077 --class security --limit 1000"
    )]
    Query {
        /// The tenant: `platform` when left out, or an Account ID.
        #[arg(long, default_value = PLATFORM)]
        tenant: String,
        /// Only the trails of this Host.
        #[arg(long)]
        host: Option<String>,
        /// Only the trails this space wrote, by its plane id.
        #[arg(long)]
        space: Option<String>,
        /// Only the records that name this zone, by its id: a view that does not verify alone.
        #[arg(long, alias = "zone-id")]
        zone: Option<String>,
        /// `security`, `operations` or `access`.
        #[arg(long)]
        class: Option<String>,
        /// The earliest record time, seconds since the epoch, inclusive.
        #[arg(long)]
        from: Option<u64>,
        /// The latest record time, seconds since the epoch, inclusive.
        #[arg(long)]
        to: Option<u64>,
        /// Where the page starts, as the page before answered it.
        #[arg(long)]
        cursor: Option<String>,
        /// Records a page carries: 1 to 1000, 100 when left out.
        #[arg(long)]
        limit: Option<u32>,
    },
    /// Each Host that ships here, or one: its trails, last contact, state, gaps and forks.
    ///
    /// Its state is `live`, `stale` after three `audit.ship_interval` without a contact, or
    /// `dead` after `audit.host_dead_after`.
    #[command(
        after_help = "Examples:\n  permguard audit hosts\n  permguard audit hosts 01a26437-4af8-7cdf-a862-9ef8d58f9abf"
    )]
    Hosts {
        /// One Host, by its id.
        host_id: Option<String>,
        /// The page after the one that answered this token.
        #[arg(long)]
        page_token: Option<String>,
    },
}

/// `permguard inventory …`.
#[derive(Debug, Subcommand)]
pub enum InventoryAction {
    /// The partition by region, cluster, Host and space, or the infrastructure serving a tenant.
    ///
    /// Each cluster is a Control Plane and the spaces that follow it, as their memberships say;
    /// an identifier whose spaces follow two Control Planes is flagged `cluster_split`. With
    /// `--tenant`, the Control and Data Planes that hold or serve its zones, their Hosts, and its
    /// usage by space and in all.
    #[command(
        after_help = "Examples:\n  permguard inventory show\n  permguard inventory show --region eu-west-1\n  permguard inventory show --tenant platform -o json"
    )]
    Show {
        /// One region of the partition only.
        #[arg(long, conflicts_with = "tenant")]
        region: Option<String>,
        /// The infrastructure serving this tenant: `platform` or an Account ID.
        #[arg(long)]
        tenant: Option<String>,
    },
    /// One Host's last report, its endpoints, its last contact and its state: `live`, `stale` or
    /// `dead`.
    #[command(
        after_help = "Examples:\n  permguard inventory host 01a26437-4af8-7cdf-a862-9ef8d58f9abf\n  permguard inventory host 01a26437-4af8-7cdf-a862-9ef8d58f9abf -o json"
    )]
    Host {
        /// The Host's `host_id`, a UUID.
        host_id: String,
    },
}

/// `permguard platform …`.
#[derive(Debug, Subcommand)]
pub enum PlatformAction {
    /// The Platform Plane's document: the Authority, Audit and Inventory Plane it names.
    ///
    /// Each with where it is reached, the Audit and Inventory Planes before them, read only, and
    /// the document's digest.
    #[command(
        after_help = "Examples:\n  permguard platform show\n  permguard --platform-endpoint https://platform.acme.com:11443 platform show -o json"
    )]
    Show,
}

#[cfg(test)]
mod tests {

    /// BUG-0112: a producer or instance written as a UUID, the spelling a Host batch uses, reads the
    /// stream its records name in 32 hex digits; any other text is passed as written.
    #[test]
    fn a_stream_id_is_read_in_either_spelling() {
        assert_eq!(
            super::stream_id("01A1FA06-1CB8-71D9-9991-E7EA3FBFB1CA").as_deref(),
            Ok("01a1fa061cb871d99991e7ea3fbfb1ca")
        );
        assert_eq!(
            super::stream_id("01a1fa061cb871d99991e7ea3fbfb1ca").as_deref(),
            Ok("01a1fa061cb871d99991e7ea3fbfb1ca")
        );
        assert_eq!(super::stream_id("peer-1").as_deref(), Ok("peer-1"));
        assert_eq!(
            super::stream_id("01a1fa06-1cb8-71d9-9991-e7ea3fbfb1cz").as_deref(),
            Ok("01a1fa06-1cb8-71d9-9991-e7ea3fbfb1cz"),
            "not hex: passed as written"
        );
    }
    use super::*;

    /// BUG-0292: every command's description, as its parent's `Commands:` list prints it, is one
    /// sentence of bounded length; what more there is to say belongs to its own `--help`.
    #[test]
    fn every_command_description_is_one_sentence() {
        fn walk(command: &clap::Command, path: &str, offenders: &mut Vec<String>) {
            for sub in command.get_subcommands() {
                let name = format!("{path} {}", sub.get_name());
                let about = sub.get_about().map(ToString::to_string).unwrap_or_default();
                let body = about.trim().trim_end_matches('.');
                let breaks = body.contains(". ") || body.contains(".\n") || body.contains("; ");
                if about.is_empty() || breaks || about.chars().count() > MAX_ABOUT {
                    offenders.push(format!("{name}: {about:?}"));
                }
                walk(sub, &name, offenders);
            }
        }
        let mut offenders = Vec::new();
        walk(&command(), "permguard", &mut offenders);
        assert!(offenders.is_empty(), "{}", offenders.join("\n"));
    }

    /// How long one description may be, in characters: a line of a `Commands:` list.
    const MAX_ABOUT: usize = 110;

    /// Windows starts the program as `permguard.exe`; the help clap renders still names it
    /// `permguard`, as the `help` command does (tests/cli.rs compares every spelling).
    #[test]
    fn the_help_names_the_program_whatever_the_executable_is_called() {
        for argv in [
            vec!["permguard.exe", "-h"],
            vec!["permguard.exe", "--help"],
            vec!["permguard.exe", "zones", "-h"],
            vec!["permguard.exe", "zones", "create", "--help"],
        ] {
            let Err(error) = command().try_get_matches_from(&argv) else {
                panic!("{argv:?}: help is answered as an early exit");
            };
            let help = error.render().to_string();
            assert!(!help.contains("permguard.exe"), "{argv:?}: {help}");
            assert!(help.contains("Usage: permguard"), "{argv:?}: {help}");
        }
    }

    /// The tree as a command line actually sees it: `global = true` arguments reach the commands
    /// that inherit them only once clap has built it, and it is the built tree that answers `-h`.
    fn built() -> clap::Command {
        let mut command = command();
        command.build();

        command
    }

    /// Every command in the tree, the root included.
    fn walk(command: &clap::Command, visit: &mut dyn FnMut(&clap::Command)) {
        visit(command);
        for subcommand in command.get_subcommands() {
            walk(subcommand, visit);
        }
    }

    /// TC-2: the command tree is the inventory `ops/command-line.md` states, read from it: every
    /// `present` row is a command and every command a `present` row, and no row that is not
    /// `present` names a command.
    /// TC-4: a ledger is named within its zone.
    #[test]
    fn test_gc_objects_names_a_ledger_within_its_zone() {
        assert!(
            command()
                .try_get_matches_from([
                    "permguard",
                    "gc",
                    "objects",
                    "plan",
                    "--ledger",
                    "l1",
                    "--out",
                    "p"
                ])
                .is_err()
        );
        assert!(
            command()
                .try_get_matches_from([
                    "permguard",
                    "gc",
                    "objects",
                    "plan",
                    "--zone",
                    "z1",
                    "--ledger",
                    "l1",
                    "--out",
                    "p"
                ])
                .is_ok()
        );
    }

    /// TC-2: `host config show` names the effective configuration, the one it prints.
    #[test]
    fn test_host_config_show_asks_for_the_effective_configuration() {
        assert!(
            command()
                .try_get_matches_from(["permguard", "host", "config", "show"])
                .is_err()
        );
        assert!(
            command()
                .try_get_matches_from(["permguard", "host", "config", "show", "--effective"])
                .is_ok()
        );
    }

    /// What `document`, the inventory, says against `tree`, the command paths: the commands it
    /// does not list, the `present` rows no command answers, the other rows a command answers.
    fn inventory_offences(
        document: &str,
        tree: &std::collections::BTreeSet<String>,
    ) -> (Vec<String>, Vec<String>, Vec<String>, usize) {
        let mut present = std::collections::BTreeSet::new();
        let mut elsewhere = std::collections::BTreeSet::new();
        for line in document.lines() {
            let cells: Vec<&str> = line.split('|').map(str::trim).collect();
            // `| `command` | grant | state | why |`: the leading cell is empty.
            let [_, command, _, state, why, ..] = cells.as_slice() else {
                continue;
            };
            let Some(command) = command
                .strip_prefix('`')
                .and_then(|rest| rest.strip_suffix('`'))
            else {
                continue;
            };
            match *state {
                "present" => assert!(present.insert(command.to_owned()), "`{command}` twice"),
                "server" | "absent" | "blocked" => {
                    assert!(
                        *state == "server" || !why.is_empty(),
                        "`{command}` is {state} without saying why"
                    );
                    assert!(elsewhere.insert(command.to_owned()), "`{command}` twice");
                }
                other => panic!("`{command}` has the state `{other}`"),
            }
        }
        (
            tree.difference(&present).cloned().collect(),
            present.difference(tree).cloned().collect(),
            elsewhere.intersection(tree).cloned().collect(),
            present.len(),
        )
    }

    /// The command paths of the tree.
    fn tree_paths() -> std::collections::BTreeSet<String> {
        fn leaves(
            command: &clap::Command,
            path: &str,
            out: &mut std::collections::BTreeSet<String>,
        ) {
            let subcommands: Vec<&clap::Command> = command
                .get_subcommands()
                .filter(|subcommand| subcommand.get_name() != "help")
                .collect();
            // A command is one a user runs: a leaf, or one that runs alone beside its
            // subcommands (`authority token --out` beside `authority token forget`).
            if (subcommands.is_empty() || command.is_args_conflicts_with_subcommands_set())
                && !path.is_empty()
            {
                out.insert(path.trim().to_owned());
            }
            for subcommand in subcommands {
                leaves(
                    subcommand,
                    &format!("{path} {}", subcommand.get_name()),
                    out,
                );
            }
        }
        let mut tree = std::collections::BTreeSet::new();
        leaves(&command(), "", &mut tree);
        tree
    }

    /// TC-2: the command tree is the inventory `ops/command-line.md` states, read from it: every
    /// `present` row is a command and every command a `present` row, and no row that is not
    /// `present` names a command.
    #[test]
    #[allow(clippy::expect_used)]
    fn test_the_command_tree_is_the_inventory() {
        let document = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../ops/command-line.md"),
        )
        .expect("the inventory is checked in");
        let (unlisted, missing, answered, present) = inventory_offences(&document, &tree_paths());
        assert!(present > 100, "only {present} present rows were read");
        assert!(
            unlisted.is_empty() && missing.is_empty() && answered.is_empty(),
            "commands the inventory does not list: {unlisted:?}; present rows no command answers: \
             {missing:?}; rows not present that a command answers: {answered:?}"
        );
    }

    /// Each way the tree and the inventory can part is found.
    #[test]
    fn test_the_inventory_check_finds_each_difference() {
        let document =
            "| `a b` | g | present | |\n| `c` | g | absent | TC-9 |\n| `d` | g | present | |";
        let tree: std::collections::BTreeSet<String> =
            ["a b", "c", "e"].into_iter().map(str::to_owned).collect();
        let (unlisted, missing, answered, present) = inventory_offences(document, &tree);
        assert_eq!(unlisted, ["c", "e"]);
        assert_eq!(missing, ["d"]);
        assert_eq!(answered, ["c"]);
        assert_eq!(present, 2);
    }

    #[test]
    fn test_every_command_answers_h_and_help_the_same_way() {
        let mut checked = 0;

        walk(&command(), &mut |command| {
            let help = command
                .get_arguments()
                .find(|arg| arg.get_id() == "help")
                .unwrap_or_else(|| panic!("{} has no help flag", command.get_name()));

            assert_eq!(help.get_short(), Some('h'), "{}", command.get_name());
            assert_eq!(help.get_long(), Some("help"), "{}", command.get_name());
            assert!(
                matches!(help.get_action(), clap::ArgAction::HelpShort),
                "{} answers -h with something other than the compact help",
                command.get_name()
            );
            checked += 1;
        });

        // A tree that stopped being walked would pass every assertion above.
        assert!(checked > 20, "only {checked} commands were checked");
    }

    #[test]
    fn test_every_help_in_the_tree_carries_the_banner() {
        // The uncoloured form: clap holds `before_help` as a styled string and
        // drops the escapes when it renders it back, so the coloured banner and
        // what clap returns are never equal in a terminal.
        let banner = crate::banner::plain();
        let mut checked = 0;

        walk(&command(), &mut |command| {
            for before in [command.get_before_help(), command.get_before_long_help()] {
                let rendered = before.map(ToString::to_string).unwrap_or_else(|| {
                    format!("{} has no banner above its help", command.get_name())
                });

                assert_eq!(rendered, banner, "{}", command.get_name());
            }
            checked += 1;
        });

        assert!(checked > 20, "only {checked} commands were checked");
    }

    /// The `help` subcommand is the third way of asking, and it has to be there to be answered.
    #[test]
    fn test_help_is_a_subcommand_of_every_command_that_has_subcommands() {
        let mut checked = 0;

        walk(&command(), &mut |command| {
            let others = command
                .get_subcommands()
                .filter(|subcommand| subcommand.get_name() != "help")
                .count();
            let stand_in = command
                .get_subcommands()
                .any(|subcommand| subcommand.get_name() == "help");

            assert_eq!(
                stand_in,
                others > 0,
                "{} has {others} subcommands and {} a help subcommand",
                command.get_name(),
                if stand_in { "does have" } else { "has no" }
            );
            checked += 1;
        });

        assert!(checked > 20, "only {checked} commands were checked");
    }

    /// The flags that are the same everywhere are listed together, in the same order, and `-h`
    /// closes the block — in every command, or the help stops reading the same way twice.
    #[test]
    fn test_the_global_flags_are_one_block_ending_in_help_everywhere() {
        let mut expected: Option<Vec<String>> = None;
        let mut checked = 0;

        walk(&built(), &mut |command| {
            let mut global: Vec<&clap::Arg> = command
                .get_arguments()
                .filter(|arg| arg.get_help_heading() == Some(GLOBAL_HEADING))
                .collect();
            global.sort_by_key(|arg| arg.get_display_order());

            let names: Vec<String> = global
                .iter()
                .filter_map(|arg| arg.get_long())
                // Only the root can be asked its version without naming a command.
                .filter(|long| *long != "version")
                .map(ToOwned::to_owned)
                .collect();

            assert_eq!(
                names.last().map(String::as_str),
                Some("help"),
                "{} does not close its global block with --help",
                command.get_name()
            );

            // A command's own flag of the same name stands in for the global one there:
            // `tenants fence exclude --data-plane` names the replica excluded, never a target.
            let own: Vec<&str> = command
                .get_arguments()
                .filter(|arg| arg.get_help_heading() != Some(GLOBAL_HEADING))
                .filter_map(|arg| arg.get_long())
                .collect();
            match &expected {
                None => expected = Some(names),
                Some(first) => {
                    let first: Vec<String> = first
                        .iter()
                        .filter(|name| !own.contains(&name.as_str()))
                        .cloned()
                        .collect();
                    assert_eq!(first, names, "{}", command.get_name());
                }
            }

            checked += 1;
        });

        assert!(checked > 20, "only {checked} commands were checked");
    }

    /// A flag or an argument with nothing beside it in the help is one the reader has to guess at.
    #[test]
    fn test_every_argument_in_the_tree_says_what_it_is() {
        let mut checked = 0;

        walk(&built(), &mut |command| {
            for arg in command.get_arguments() {
                assert!(
                    arg.get_help().is_some(),
                    "{} {} carries no description",
                    command.get_name(),
                    arg.get_id()
                );
                checked += 1;
            }
        });

        assert!(checked > 100, "only {checked} arguments were checked");
    }

    /// One dialect for the environment: `[env: NAME]`, never `[env: NAME=whatever is set]`.
    #[test]
    fn test_no_help_in_the_tree_prints_the_value_of_an_environment_variable() {
        let mut checked = 0;

        walk(&built(), &mut |command| {
            for arg in command.get_arguments() {
                assert!(
                    arg.is_hide_env_values_set(),
                    "{} {} would print what its variable is set to",
                    command.get_name(),
                    arg.get_id()
                );
                checked += 1;
            }
        });

        assert!(checked > 100, "only {checked} arguments were checked");
    }

    /// The `permguard …` part of an example: the stage of the pipeline that runs this CLI, up to a
    /// redirection, split the way a shell would split it.
    fn invocation(example: &str) -> Option<Vec<String>> {
        let stage = example
            .split('|')
            .map(str::trim)
            .find(|stage| stage.starts_with("permguard"))?;
        let stage = stage.split('>').next().unwrap_or(stage).trim();

        let mut argv = Vec::new();
        let mut word = String::new();
        let mut quoted = false;

        for character in stage.chars() {
            match character {
                '"' => quoted = !quoted,
                character if character.is_whitespace() && !quoted => {
                    if !word.is_empty() {
                        argv.push(std::mem::take(&mut word));
                    }
                }
                character => word.push(character),
            }
        }

        if !word.is_empty() {
            argv.push(word);
        }

        Some(argv)
    }

    /// Examples belong to the commands that do something, and to those only: a group's help is
    /// already the list of its subcommands, and examples put there duplicate the leaves and go
    /// stale on their own.
    #[test]
    fn test_every_command_that_does_something_shows_examples() {
        let mut leaves = 0;

        walk(&command(), &mut |command| {
            // The stand-in is a command of clap's tree, not of the CLI's vocabulary.
            if command.get_name() == "help" {
                return;
            }

            // A leaf, or a command that runs alone beside its subcommands.
            let does_something = command
                .get_subcommands()
                .all(|subcommand| subcommand.get_name() == "help")
                || command.is_args_conflicts_with_subcommands_set();
            // What follows the help is the command's detail, when it has more to say than its one
            // sentence (BUG-0292), then its examples: only the examples are checked here.
            let examples = command.get_after_help().and_then(|text| {
                let text = text.to_string();
                text.find("Examples:\n").map(|at| text[at..].to_owned())
            });

            match (does_something, examples) {
                (true, Some(text)) => {
                    assert!(
                        text.starts_with("Examples:\n"),
                        "{} puts something other than examples after its help",
                        command.get_name()
                    );
                    assert!(
                        text.lines().skip(1).count() >= 2,
                        "{} shows fewer than two examples",
                        command.get_name()
                    );
                    leaves += 1;
                }
                (true, None) => panic!("{} shows no examples", command.get_name()),
                (false, Some(_)) => panic!(
                    "{} lists subcommands and carries examples of its own",
                    command.get_name()
                ),
                (false, None) => {}
            }
        });

        assert!(leaves > 30, "only {leaves} commands were checked");
    }

    /// Every example is a command line this CLI accepts. Without this, a renamed flag leaves the
    /// examples that used it wrong, and wrong at a pace nobody notices.
    #[test]
    fn test_every_example_is_a_command_line_that_parses() {
        let mut checked = 0;

        walk(&command(), &mut |command| {
            let Some(after) = command.get_after_help() else {
                return;
            };
            // The detail before the examples is prose, not command lines (BUG-0292).
            let after = after.to_string();
            let Some(at) = after.find("Examples:\n") else {
                return;
            };

            for line in after[at..].lines().skip(1) {
                let Some(argv) = invocation(line) else {
                    panic!(
                        "{}: `{}` runs no permguard",
                        command.get_name(),
                        line.trim()
                    )
                };

                assert!(
                    super::command().try_get_matches_from(&argv).is_ok(),
                    "{}: `{}` is not a command line this CLI accepts",
                    command.get_name(),
                    line.trim()
                );
                checked += 1;
            }
        });

        assert!(checked > 60, "only {checked} examples were checked");
    }

    /// BUG-0225: every membership `--selector` an example passes is one the Host accepts, a resource of one
    /// plane with its zone and ledger by id, so running the example is not refused for its grammar.
    #[test]
    fn test_every_example_selector_is_a_resource_selector() {
        let mut checked = 0;

        walk(&command(), &mut |command| {
            let Some(after) = command.get_after_help() else {
                return;
            };
            let after = after.to_string();
            let Some(at) = after.find("Examples:\n") else {
                return;
            };
            for line in after[at..].lines().skip(1) {
                // A membership's selector: `--selector` elsewhere is a Kubernetes label selector.
                let Some(argv) =
                    invocation(line).filter(|argv| argv.iter().any(|a| a == "members"))
                else {
                    continue;
                };
                for pair in argv.windows(2) {
                    if pair[0] == "--selector" {
                        assert!(
                            permguard_core::authz::Selector::parse(&pair[1]).is_ok(),
                            "{}: `{}` is not a selector the Host accepts",
                            command.get_name(),
                            pair[1]
                        );
                        checked += 1;
                    }
                }
            }
        });

        assert!(checked >= 3, "only {checked} selectors were checked");
    }

    #[test]
    fn test_zone_answers_to_the_same_two_spellings_everywhere() {
        let mut checked = 0;

        walk(&command(), &mut |command| {
            for arg in command.get_arguments() {
                // Positionals cannot carry an alias, and do not need one.
                if arg.get_id() != "zone" || arg.get_long().is_none() {
                    continue;
                }

                let aliases = arg.get_all_aliases().unwrap_or_default();
                assert!(
                    aliases.contains(&"zone-id"),
                    "{} takes --zone but not --zone-id",
                    command.get_name()
                );
                checked += 1;
            }
        });

        assert!(checked > 5, "only {checked} --zone flags were checked");
    }

    #[test]
    fn test_no_option_is_reachable_by_a_short_name_alone() {
        walk(&command(), &mut |command| {
            for arg in command.get_arguments() {
                if arg.get_short().is_some() {
                    assert!(
                        arg.get_long().is_some(),
                        "{} has -{} with no long spelling",
                        command.get_name(),
                        arg.get_short().unwrap_or('?')
                    );
                }
            }
        });
    }
}
