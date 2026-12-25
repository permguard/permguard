// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! `discover <url>`: walk the discovery chain from one address (WP-7.4b).

use std::process::ExitCode;
use std::time::Duration;

use crate::args::Globals;
use crate::discover::DiscoverError;
use crate::failure::{EXIT_READY, EXIT_UNAVAILABLE, EXIT_USAGE, Failure};
use crate::session::{open_store, render};
use crate::trace::{self, Trace};
use permguard_client::http::Client;

pub fn discover_command(
    globals: &Globals,
    url: &str,
    timeout: u64,
    trace: &Trace,
) -> Result<ExitCode, Failure> {
    // The address the operator typed is judged first: a typo is a usage error, never hidden behind
    // a configuration that does not read (after the review).
    crate::discover::start_address(url).map_err(Failure::usage)?;
    let store = open_store(globals, trace)?;
    // The TLS flags as `inspect` reads them, no token: discovery is unauthenticated, and a link
    // may name another host. The credential, when one is configured, is shown to every listener
    // that asks for a client certificate, so a Plane on one (`client_auth: credential`) answers.
    let mut tls = crate::target::base_tls(globals, &store, trace)?;
    if let Some(files) = crate::target::credential_files(globals, &store, trace)? {
        files.shown_on(&mut tls);
    }
    if tls.skip_verify {
        trace::warn("TLS certificate verification is disabled: the endpoint is not authenticated");
    }
    let within = Duration::from_secs(timeout.max(1));
    // TLS is made ready whatever the first address: a link may lead to an HTTPS one.
    let client = Client::new(within, tls.clone(), true).map_err(Failure::usage)?;
    let report =
        crate::discover::discover(&client, &tls, url, trace).map_err(|error| match error {
            DiscoverError::Address(why) => Failure::usage(why),
            DiscoverError::Unreachable(why) => Failure::unavailable(why),
            DiscoverError::Unanswered(failed, why) => {
                Failure::from_client(&permguard_client::failure::Failure {
                    detail: why,
                    ..failed
                })
            }
        })?;
    render(&report, globals.output, trace)?;
    // A listener that asks for a certificate none was shown for is the operator's to fix, before a
    // link that did not answer, as `inspect` puts a refused Plane before an unreachable one.
    Ok(ExitCode::from(if report.asks_client_certificate() {
        EXIT_USAGE
    } else if report.complete {
        EXIT_READY
    } else {
        EXIT_UNAVAILABLE
    }))
}
