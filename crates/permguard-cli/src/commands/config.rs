// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The CLI's own configuration: read it, write it, and say which layer each
//! value came from — the question an operator asks when a command talks to
//! the wrong server.

use std::path::PathBuf;
use std::process::ExitCode;

use crate::args::{ConfigAction, Globals, ResolveAction};
use crate::config;
use crate::failure::{EXIT_READY, Failure};
use crate::session::{open_store, render};
use crate::trace::Trace;

pub fn config_command(
    globals: &Globals,
    action: ConfigAction,
    trace: &Trace,
) -> Result<ExitCode, Failure> {
    let mut store = open_store(globals, trace)?;

    // A first `config` command leaves a file to look at and edit, which is what makes the settings
    // discoverable at all. Reading a setting does not need one, so `get` does not create it.
    if !matches!(action, ConfigAction::Get { .. })
        && config::ensure(&store).map_err(Failure::usage)?
    {
        trace.say(format!("created {}", store.path().display()));
    }

    match action {
        ConfigAction::Show => render(
            &config::show(&store, &|key| flag_of(globals, key)),
            globals.output,
            trace,
        )?,
        ConfigAction::Get { key } => {
            let report =
                config::get(&store, &key, &|key| flag_of(globals, key)).map_err(Failure::usage)?;

            render(&report, globals.output, trace)?;
        }
        ConfigAction::Set { key, value } => {
            let report = config::set(&mut store, &key, &value).map_err(Failure::usage)?;

            render(&report, globals.output, trace)?;
        }
        ConfigAction::Reset { key } => {
            let report = config::reset(&mut store, key.as_deref()).map_err(Failure::usage)?;

            render(&report, globals.output, trace)?;
        }
        ConfigAction::Resolve { action } => match action {
            ResolveAction::Add { key, url } => {
                let report = config::resolve_add(&mut store, &key, &url).map_err(Failure::usage)?;
                render(&report, globals.output, trace)?;
            }
            ResolveAction::List => render(&config::resolve_list(&store), globals.output, trace)?,
            ResolveAction::Remove { key } => {
                let report = config::resolve_remove(&mut store, &key).map_err(Failure::usage)?;
                render(&report, globals.output, trace)?;
            }
        },
    }

    Ok(ExitCode::from(EXIT_READY))
}

/// The value a global flag of this invocation gives `key`, as every other command reads it, so
/// `config get` and `config show` report the value a command run with the same flags would use,
/// marked `flag` (BUG-0013, BUG-0372). The endpoint flags never reach here: `config` reaches the
/// workspace alone and refuses them.
fn flag_of(globals: &Globals, key: &str) -> Option<String> {
    let path = |given: &Option<PathBuf>| given.as_ref().map(|path| path.display().to_string());
    // clap reads these from their variable as well, so a value equal to the variable's is the
    // environment's, which the environment layer reports.
    let unless_environment = |given: &Option<PathBuf>| {
        path(given).filter(|value| {
            crate::settings::setting(key)
                .and_then(|setting| crate::settings::environment(setting.env))
                .as_deref()
                != Some(value.as_str())
        })
    };
    match key {
        "auth.token_file" => path(&globals.token_file),
        "auth.token_key_file" => path(&globals.token_key_file),
        "auth.client.platform" => globals.platform.clone(),
        "auth.client.platform_endpoint" => globals.platform_endpoint.clone(),
        "auth.client.tls_ca_file" => path(&globals.authority_tls_ca_file),
        "auth.client.tls_server_name" => globals.authority_tls_server_name.clone(),
        "tls.server_name" => globals.tls_server_name.clone(),
        "tls.ca_file" => unless_environment(&globals.tls_ca_file),
        "credential.cert" => unless_environment(&globals.credential_cert),
        "credential.chain" => unless_environment(&globals.credential_chain),
        "credential.key" => unless_environment(&globals.credential_key),
        "control-plane.identifier" => globals.control_plane.clone(),
        "data-plane.identifier" => globals.data_plane.clone(),
        "credential.spiffe.socket" => globals.credential_spiffe_socket.clone(),
        "credential.spiffe.id" => globals.credential_spiffe_id.clone(),
        "credential.jwt.file" => path(&globals.credential_jwt_file),
        "auth.client.platform_anchor" => path(&globals.platform_anchor),
        _ => None,
    }
}
