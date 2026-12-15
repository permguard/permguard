// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! `permguard audit trails`, `records`, `export`, `query` and `hosts` (`req1-iam-community.md`
//! Audit reads): toward the Audit Plane the Platform Plane names, the token asked for its
//! identifier, under `auth.client.platform_anchor` its server proved to be that identifier before
//! anything is sent.

use std::process::ExitCode;
use std::sync::Arc;

use permguard_client::audit::AuditClient;
use permguard_client::tls::ServerTrusted;
use permguard_host::authz::server::UnderAnchor;

use super::host::{Reserved, render_json, rooted_file};
use crate::args::{AuditPlaneAction, Globals};
use crate::failure::{EXIT_READY, Failure};
use crate::trace::Trace;

/// The Audit Plane the Platform Plane names, over a connection that presents the configured
/// credential's token for its identifier.
fn audit_plane(globals: &Globals, trace: &Trace) -> Result<AuditClient, Failure> {
    let store = crate::session::open_store(globals, trace)?;
    let (record, anchor) = crate::platform::read(globals, &store, trace)?.ok_or_else(|| {
        Failure::usage(
            "the Audit Plane is the one the Platform Plane names: reach the Platform Plane at \
             --platform-endpoint or auth.client.platform_endpoint, or name it with --platform or \
             auth.client.platform",
        )
    })?;
    let audit = record.audit();
    let identifier = audit.identifier.to_string();
    let mut tls = crate::target::base_tls(globals, &store, trace)?;
    match &anchor {
        Some(anchor) => {
            trace.say(format!(
                "the Audit Plane {identifier} at {}, proved under {}",
                audit.url, anchor.file
            ));
            tls.server_trust = Some(ServerTrusted(Arc::new(UnderAnchor::new(
                Arc::clone(&anchor.anchor),
                audit.identifier.clone(),
            ))));
        }
        None => trace.say(format!(
            "the Audit Plane {identifier} at {}, trusted by its DNS name",
            audit.url
        )),
    }
    match crate::client_token::configured(globals, &store, trace)? {
        Some(crate::client_token::Configured::TokenFile(path)) => {
            tls.token = Some(crate::target::read_token(&path)?);
        }
        Some(_) => {
            if let Some(client) = crate::client_token::client(globals, &store, trace)? {
                tls.authorizer = Some(Arc::new(client).toward(Some(&identifier)));
            }
        }
        None => {
            return Err(Failure::usage(
                "no credential is configured: a certificate (--tls-cert-file and \
                 --tls-key-file), an SVID (--spiffe-socket) or an access key \
                 (--secret-key-file); or --token-file",
            ));
        }
    }
    AuditClient::new(&audit.url, &tls, crate::narrator::for_run(globals.verbose))
        .map_err(Failure::usage)
}

fn failed(failure: permguard_client::failure::Failure) -> Failure {
    Failure::from_client(&failure)
}

fn text<T: ToString>(value: Option<T>) -> Option<String> {
    value.map(|value| value.to_string())
}

/// Runs one `audit …` command.
pub fn audit_command(
    globals: &Globals,
    action: AuditPlaneAction,
    trace: &Trace,
) -> Result<ExitCode, Failure> {
    // The file first, for an export: what the Audit Plane answers has somewhere to go.
    let reserved = match &action {
        AuditPlaneAction::Export { out, .. } => {
            Some((Reserved::claim(&rooted_file(globals, out))?, out.clone()))
        }
        _ => None,
    };
    let audit = audit_plane(globals, trace)?;
    let answered = match action {
        AuditPlaneAction::Trails { tenant, page_token } => {
            audit.trails(&tenant, page_token).map_err(failed)?
        }
        AuditPlaneAction::Records {
            tenant,
            trail,
            zone,
            from,
            to,
            cursor,
            limit,
        } => audit
            .records(
                &tenant,
                &trail,
                &[
                    ("zone", zone),
                    ("from", text(from)),
                    ("to", text(to)),
                    ("cursor", cursor),
                    ("limit", text(limit)),
                ],
            )
            .map_err(failed)?,
        AuditPlaneAction::Export { tenant, trail, .. } => {
            let export = audit.export(&tenant, &trail).map_err(failed)?;
            let text = serde_json::to_vec_pretty(&export).map_err(Failure::internal)?;
            if let Some((reserved, out)) = reserved {
                reserved.fill(&text)?;
                serde_json::json!({
                    "trail": export["trail"]["digest"],
                    "records": export["records"].as_array().map_or(0, Vec::len),
                    "checkpoints": export["checkpoints"].as_array().map_or(0, Vec::len),
                    "file": out.display().to_string(),
                })
            } else {
                export
            }
        }
        AuditPlaneAction::Query {
            tenant,
            host,
            space,
            zone,
            class,
            from,
            to,
            cursor,
            limit,
        } => audit
            .query(
                &tenant,
                &[
                    ("host_id", host),
                    ("space", space),
                    ("zone", zone),
                    ("class", class),
                    ("from", text(from)),
                    ("to", text(to)),
                    ("cursor", cursor),
                    ("limit", text(limit)),
                ],
            )
            .map_err(failed)?,
        AuditPlaneAction::Hosts {
            host_id,
            page_token,
        } => audit
            .hosts(host_id.as_deref(), page_token)
            .map_err(failed)?,
    };
    render_json(&answered, globals, trace)?;
    Ok(ExitCode::from(EXIT_READY))
}
