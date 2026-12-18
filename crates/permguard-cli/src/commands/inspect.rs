// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! `inspect`: ask every configured plane what it is and whether it is ready,
//! and turn the answers into an exit status a deployment can gate on.

use std::process::ExitCode;
use std::time::Duration;

use crate::args::Globals;
use crate::failure::Failure;
use crate::inspect;
use crate::session::{open_store, render};
use crate::trace::{self, Trace};
use crate::{EXIT_NOT_READY, EXIT_READY, EXIT_UNREACHABLE, EXIT_USAGE};
use permguard_client::http::Client;

pub fn inspect_command(
    globals: &Globals,
    timeout: u64,
    trace: &Trace,
) -> Result<ExitCode, Failure> {
    let store = open_store(globals, trace)?;
    // Each configured Plane, by its identifier and the address it resolves to: a Plane whose
    // identifier is not configured is not probed, and at least one is.
    let configured = |plane: crate::target::Plane, key: &str| -> Result<_, Failure> {
        let named = match plane {
            crate::target::Plane::Control => globals.control_plane.is_some(),
            crate::target::Plane::Data => globals.data_plane.is_some(),
        } || crate::target::setting_value(key, &store).is_some();
        named
            .then(|| crate::target::plane(plane, globals, &store, trace))
            .transpose()
    };
    let mut planes: Vec<(
        &'static str,
        Option<permguard_core::identifier::Identifier>,
        String,
    )> = Vec::new();
    // The Platform Plane first, when the configuration names it: by its identifier when given,
    // at its address (`req1-iam-community.md` CL CLI, `inspect`; D-378).
    if let Some((identifier, address)) = crate::platform::named(globals, &store)? {
        planes.push(("platform", identifier, address));
    }
    if let Some(reached) = configured(crate::target::Plane::Control, "control-plane.identifier")? {
        planes.push(("control", Some(reached.identifier), reached.endpoint));
    }
    if let Some(reached) = configured(crate::target::Plane::Data, "data-plane.identifier")? {
        planes.push(("data", Some(reached.identifier), reached.endpoint));
    }
    if planes.is_empty() {
        return Err(Failure::usage(
            "no Plane is configured: inspect probes each Plane named by its identifier, \
             control-plane.identifier (--control-plane) and data-plane.identifier (--data-plane), \
             and the Platform Plane auth.client.platform_endpoint names",
        ));
    }
    let endpoints = planes
        .iter()
        .map(|(plane, _, address)| {
            permguard_client::Endpoint::parse(address)
                .map(|endpoint| (*plane, endpoint))
                .map_err(|error| Failure::usage(error.to_string()))
        })
        .collect::<Result<Vec<_>, _>>()?;

    // The probes read what every Plane serves: a token given in a file is sent as it is, as
    // before; a credential that asks its own tokens asks none here, one token never serving two
    // Planes (`req1-iam-community.md` After the token, One audience a Plane).
    let mut tls = crate::target::base_tls(globals, &store, trace)?;
    // The configured attestation is shown on the handshake, as every command shows it, so a
    // listener that asks a client certificate (`client_auth: attestation`) answers the probe; it
    // asks no token.
    if let Some((certificate, key)) = crate::target::attestation_files(globals, &store, trace)? {
        tls.cert_file = Some(certificate);
        match key {
            crate::client_token::KeyOf::File(key) => tls.key_file = Some(key),
            crate::client_token::KeyOf::Pem(pem) => {
                tls.key_pem = Some(permguard_client::tls::Credential::new(pem.to_vec()));
            }
        }
    }
    if let Some(crate::client_token::Configured::TokenFile(path)) =
        crate::client_token::configured(globals, &store, trace)?
    {
        tls.token = Some(crate::target::read_token(&path)?);
    }
    // A token goes to no plane unless each is verified TLS (TC-1).
    for (_, endpoint) in &endpoints {
        tls.token_allowed(endpoint.is_tls())
            .map_err(Failure::usage)?;
    }
    // gRPC verifies or refuses: skipping verification over grpcs is a usage error, said here
    // rather than reported as a plane that could not be reached.
    // Over `grpcs://` only: a plain `grpc://` plane has no certificate to verify (BUG-0331).
    let grpcs = |endpoint: &permguard_client::Endpoint| endpoint.is_grpc() && endpoint.is_tls();
    if tls.skip_verify && endpoints.iter().any(|(_, endpoint)| grpcs(endpoint)) {
        return Err(Failure::usage(
            "--tls-skip-verify is not supported over grpcs: trust the CA with --tls-ca-file",
        ));
    }
    let needs_tls = endpoints.iter().any(|(_, endpoint)| endpoint.is_tls());

    if needs_tls {
        if tls.skip_verify {
            // Said whether or not narration was asked for: an operator who does not know this is on
            // believes they checked something they did not.
            trace::warn(
                "TLS certificate verification is disabled: the endpoint is not authenticated",
            );
        }

        trace.say(format!(
            "TLS: {}, trust anchors from {}",
            if tls.is_mutual() {
                "mutual"
            } else {
                "server authentication only"
            },
            tls.ca_file
                .as_deref()
                .map(|path| path.display().to_string())
                .unwrap_or_else(|| "the platform store".to_owned())
        ));
    }

    let within = Duration::from_secs(timeout.max(1));
    // Each Plane through a client of its own, which proves its identifier by its certificate's
    // URI SAN in the handshake (D-883): one that names another is refused, `identity_mismatch`.
    let mut report = inspect::inspect_none();
    for ((_, identifier, address), asked) in planes.iter().zip(&endpoints) {
        let mut proving = tls.clone();
        proving.expect_identifier = identifier.as_ref().map(ToString::to_string);
        let client = Client::new(within, proving.clone(), needs_tls).map_err(Failure::usage)?;
        let prober = inspect::Prober {
            client: &client,
            tls: &proving,
            timeout: within,
        };
        let mut probed = inspect::inspect(&prober, std::slice::from_ref(asked), trace);
        let mut inspected = probed.planes.remove(0);
        inspected.identifier = identifier.as_ref().map(ToString::to_string);
        let answered =
            inspected.status.is_reachable() && inspected.status != inspect::Status::Refused;
        match identifier {
            // A Control Plane serves its first-contact proof too, checked as a workspace
            // remote's: what it proves is that proof's.
            Some(identifier) if inspected.plane == "control" => {
                match crate::proof::prove(address, &tls, identifier, globals, &store, trace) {
                    Ok(proved) => inspected.proves = Some(proved.identifier.to_string()),
                    Err(failure) => {
                        if failure.code == permguard_core::codes::client::IDENTITY_MISMATCH {
                            report.refused += 1;
                        }
                        inspected.unproved = Some(failure.message);
                    }
                }
            }
            Some(identifier) if answered && asked.1.is_tls() => {
                inspected.proves = Some(identifier.to_string());
            }
            Some(_) if answered => {
                inspected.unproved =
                    Some("reached in the clear: no certificate proves its identifier".to_owned());
            }
            Some(_) => {}
            None => {
                inspected.unproved = Some(
                    "no identifier is configured for it (auth.client.platform): its certificate \
                     is checked by its DNS name alone"
                        .to_owned(),
                );
            }
        }
        report.add(inspected);
    }

    render(&report, globals.output, trace)?;

    // The report is the answer, so a plane that is down is not an error. What the status carries is
    // the one thing a script cannot read from a report it did not parse: a plane that refused this
    // client is the operator's to fix, `64` (BUG-0086); nothing answered, so there was no runtime to
    // inspect, is `69`, retried later like every other target that did not answer (DEC-0008 option
    // A retired the `1` it was); a runtime that answered and is not serving yet is `2`.
    Ok(ExitCode::from(if report.refused > 0 {
        EXIT_USAGE
    } else if report.reachable == 0 {
        EXIT_UNREACHABLE
    } else if report.ready < report.total {
        EXIT_NOT_READY
    } else {
        EXIT_READY
    }))
}
