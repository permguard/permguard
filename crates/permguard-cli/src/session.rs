// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What every command needs before it can do anything: where the operator's
//! configuration is, which endpoint a flag or a file or a default resolved
//! to, and how a report reaches standard output.
//!
//! Shared plumbing, not a command — which is why it is here and not in
//! `commands/`, and why `main.rs` holds nothing but the dispatch.

use std::path::{Path, PathBuf};

use crate::args::Globals;
use crate::failure::Failure;
use crate::output::{OutputFormat, Report, emit};
use crate::settings::{self, Origin, Store};
use crate::trace::Trace;
use permguard_client::Endpoint;

pub fn resolve_endpoint_url(
    key: &str,
    flag: Option<&str>,
    store: &Store,
    trace: &Trace,
) -> Result<String, Failure> {
    let setting = settings::setting(key).ok_or_else(|| {
        // Unreachable: the keys are compiled in.
        Failure::internal(format!("`{key}` is not a setting"))
    })?;
    let resolved = settings::resolve(setting, store.file(), flag, &settings::environment);
    trace.say(format!("{key} = {} [{}]", resolved.value, resolved.origin));
    unset(setting, &resolved.value)?;
    // Read through the one endpoint grammar, whatever layer named it, and handed on in its
    // canonical form: a flag, the environment and `config set` accept the same endpoints and
    // mean the same thing by them (DEC-0017, BUG-0110).
    Endpoint::parse(&resolved.value)
        .map(|endpoint| endpoint.to_string())
        .map_err(|error| {
            Failure::usage(match resolved.origin {
                Origin::Default => format!("{error}"),
                origin => format!("{error} (from the {origin})"),
            })
        })
}

/// An endpoint nothing configured, one with no default such as the Host's, said as what it is
/// and with the three ways to give it (BUG-0241), never as an empty endpoint that does not parse.
fn unset(setting: &settings::Setting, value: &str) -> Result<(), Failure> {
    if !value.is_empty() {
        return Ok(());
    }
    let flag = match setting.key {
        "control-plane.endpoint" => "--control-endpoint",
        "data-plane.endpoint" => "--data-endpoint",
        "host.endpoint" => "--host-endpoint",
        other => other,
    };
    Err(Failure::usage(format!(
        "no {} is configured: pass {flag}, set {}, or run `permguard config set {} <URL>`",
        setting.key, setting.env, setting.key
    )))
}

/// A path a flag named, resolved the way `-w` says every relative path is.
///
/// `-w` is documented as "the directory relative paths are resolved against", and a flag that
/// resolved its own against the process's current directory instead would make that sentence false
/// for exactly the arguments a person passes by hand. An absolute path is already an answer and is
/// left alone; `-` is standard input and never reaches here.
///
/// The default `-w` is `.`, so a command that names no working directory behaves as it always did.
pub fn rooted(globals: &Globals, path: &str) -> PathBuf {
    let named = Path::new(path);
    if named.is_absolute() {
        return named.to_path_buf();
    }

    globals.workdir.join(named)
}

pub fn open_store(globals: &Globals, trace: &Trace) -> Result<Store, Failure> {
    let path = match globals.config.as_deref() {
        Some(named) => rooted(globals, named),
        None => settings::config_path(None).map_err(Failure::usage)?,
    };

    trace.say(format!("configuration file: {}", path.display()));

    Store::open(path).map_err(Failure::usage)
}

pub fn render<R: Report>(report: &R, format: OutputFormat, trace: &Trace) -> Result<(), Failure> {
    match emit(report, format) {
        Ok(()) => Ok(()),
        Err(error) => match error.downcast::<std::io::Error>() {
            Ok(error) => written(Err(error), trace),
            Err(error) => Err(Failure::internal(format!("{error:#}"))),
        },
    }
}

/// What a write to the output, `outcome`, makes of the run.
///
/// A reader that stopped early, `permguard inspect | head -1`, had what it wanted: that is how a
/// pipe ends, not a failure. Any other error left the answer incomplete, and the run fails.
pub fn written(outcome: std::io::Result<()>, trace: &Trace) -> Result<(), Failure> {
    match outcome {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::BrokenPipe => {
            trace.say("output closed early");

            Ok(())
        }
        Err(error) => Err(Failure::internal(format!("writing the output: {error}"))),
    }
}
