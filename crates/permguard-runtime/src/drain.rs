// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What a Host does of its evidence as it stops: it ships what it owes, and a recovery drain that
//! completed prints its receipt (WP-5.8, TD-2).

use std::time::Instant;

use anyhow::{Result, anyhow};
use permguard_core::Drained;
use permguard_host::api::HostApi;
use permguard_host::api::members::MembershipsApi;

/// The component the drain logs as.
const COMPONENT: &str = "host";

/// Prints the drain receipt of a recovery drain that completed (TD-2): one JSON line on standard
/// output, `{"drain_receipt": {"receipt", "bundle"}}`, which the drain controller reads from the
/// Job's log. A receipt the Host refuses to issue (a stream still behind) fails the drain, so the
/// Job never ends in success without one.
pub fn print_receipt(api: &HostApi) -> Result<()> {
    use std::io::Write as _;

    let export = api
        .drain_receipt()
        .map_err(|error| anyhow!("issuing the drain receipt: {error}"))?;
    let line = serde_json::json!({ "drain_receipt": export });
    let mut out = std::io::stdout().lock();
    writeln!(out, "{line}").map_err(|error| anyhow!("printing the drain receipt: {error}"))?;
    out.flush()
        .map_err(|error| anyhow!("printing the drain receipt: {error}"))?;
    tracing::info!(
        event.name = "host.drain_receipt",
        component = COMPONENT,
        "the drain completed and its signed receipt is printed"
    );
    Ok(())
}

/// The evidence drained at shutdown for a Host with no listener: the producers ship to their
/// required subscriptions before the deadline, and a stream left behind makes the drain
/// incomplete, marked `unshipped` and resumed at the next start.
///
/// A served Host does this in its Operations API's service, after its requests. A Host embedded in
/// an application has no such service, and would otherwise stop with decisions it owes a
/// coordinator and say nothing: a composition that makes it a member registers this.
#[derive(Debug, Default)]
pub struct EvidenceDrain;

impl permguard_core::Service for EvidenceDrain {
    fn name(&self) -> &'static str {
        "evidence-drain"
    }

    /// Nothing starts: the periodic passes are the composition's, and this is their last one.
    fn start<'a>(
        &'a self,
        _context: &'a permguard_core::ServerContext<'a>,
    ) -> permguard_core::BoxFuture<'a, Result<()>> {
        Box::pin(std::future::ready(Ok(())))
    }

    fn drain<'a>(
        &'a self,
        context: &'a permguard_core::ServerContext<'a>,
        deadline: Instant,
    ) -> permguard_core::BoxFuture<'a, Result<Drained>> {
        Box::pin(async move {
            match context.extension::<MembershipsApi>() {
                // No membership side, so nothing is owed anybody.
                None => Ok(Drained::Complete),
                Some(api) => crate::shipping::drain(&api, deadline).await,
            }
        })
    }
}
