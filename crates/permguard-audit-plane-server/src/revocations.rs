// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Hosts the Authority Plane revoked, learnt by the Audit Plane, and their keys reported
//! (`req1-iam-community.md` Revocation, Host compromised; CL Memberships: "Control and Audit Planes
//! report a revoked Host's keys with `keys.report`").
//!
//! ```text
//! every revocation.refresh, with the Audit Plane's own token (key-reporter@plane/authority):
//!   GET  /authority/v1/revocations        the Hosts revoked, read under keys.report
//!   each enrolled here, not revoked here  ─▶ revoked here: its registrations and keys refused
//!   POST /authority/v1/revocations/keys   each revoked Host's keys, until acknowledged
//! ```
//!
//! A report refused or unanswered stays pending and goes again at the next pass; meanwhile the
//! Audit Plane already refuses those keys.

use std::sync::{Arc, Mutex, PoisonError};

use permguard_audit_plane::{AuditPlane, COMPONENT, Composition};
use permguard_core::authz::Principal;
use permguard_core::identifier::Identifier;
use permguard_core::{BoxFuture, PlaneContext, PlaneTask, codes};
use permguard_host::membership::registration::report::{self, KeyReport, KeyReports};
use permguard_host::session::Refusal;
use permguard_server::plane::in_process::{Authority, Registrants};

/// The revocations' path at the Authority Plane.
const REVOCATIONS: &str = "/authority/v1/revocations";
/// Where a revoked Host's keys are reported.
const REPORT: &str = "/authority/v1/revocations/keys";
/// The most revocations one page asks for.
const PAGE: usize = 1000;

fn unavailable(reason: impl Into<String>) -> Refusal {
    Refusal {
        code: codes::common::UNAVAILABLE,
        reason: reason.into(),
    }
}

/// The Authority Plane, as the Audit Plane reports keys to it.
struct Reporting<'a>(&'a Authority);

impl KeyReports for Reporting<'_> {
    fn report<'a>(&'a self, report: &'a KeyReport) -> BoxFuture<'a, Result<(), Refusal>> {
        Box::pin(async move {
            let body =
                serde_json::to_string(report).map_err(|error| unavailable(error.to_string()))?;
            // The same report sent again is the same change: its key is its digest, so a retry
            // after a lost answer is answered with the first result.
            let key = permguard_core::encoding::hex(
                ring::digest::digest(&ring::digest::SHA256, body.as_bytes()).as_ref(),
            );
            let answer = self
                .0
                .client
                .request_keyed(&self.0.endpoint, "POST", REPORT, Some(&body), &key)
                .map_err(|error| unavailable(error.to_string()))?;
            if answer.status == 200 {
                Ok(())
            } else {
                Err(unavailable(format!(
                    "the Authority Plane answered {}: {}",
                    answer.status, answer.body
                )))
            }
        })
    }
}

/// The Hosts revoked at the Authority Plane, every page of its revocations read.
fn revoked_hosts(authority: &Authority) -> Result<Vec<Identifier>, String> {
    let mut hosts = Vec::new();
    let mut page_token = String::new();
    loop {
        let path = if page_token.is_empty() {
            format!("{REVOCATIONS}?page_size={PAGE}")
        } else {
            format!("{REVOCATIONS}?page_size={PAGE}&page_token={page_token}")
        };
        let answer = authority
            .client
            .get(&authority.endpoint, &path)
            .map_err(|error| error.to_string())?;
        if answer.status != 200 {
            return Err(format!(
                "the Authority Plane answered {}: {}",
                answer.status, answer.body
            ));
        }
        let page: serde_json::Value = serde_json::from_str(&answer.body)
            .map_err(|error| format!("the revocations do not read: {error}"))?;
        for revocation in page["revocations"].as_array().into_iter().flatten() {
            if revocation["revoked"] == "host"
                && let Some(identifier) = revocation["identifier"].as_str()
                && let Ok(identifier) = Identifier::parse(identifier)
            {
                hosts.push(identifier);
            }
        }
        match page["next_page_token"].as_str() {
            Some(next) if !next.is_empty() && next != page_token => page_token = next.to_owned(),
            _ => return Ok(hosts),
        }
    }
}

/// One pass: the revocations read, the Hosts enrolled here that they name revoked here, and every
/// report pending sent.
fn pass(
    plane: &AuditPlane,
    registrants: &Registrants,
    runtime: &tokio::runtime::Handle,
) -> Result<(usize, usize), String> {
    let authority = registrants.authority(plane.identifier())?;
    let revoked = revoked_hosts(&authority)?;
    // The Audit Plane acts as itself, vouched for by the Authority Plane it reports to.
    let initiator =
        Principal::identified(authority.identifier.to_string(), plane.identifier().clone());
    let now_revoked = plane
        .hosts_revoked(&revoked, &initiator)
        .map_err(|refusal| refusal.to_string())?;
    let acknowledged = runtime
        .block_on(report::send(
            plane.registrar(),
            &Reporting(&authority),
            &initiator,
        ))
        .map_err(|refusal| refusal.reason)?;
    Ok((now_revoked, acknowledged))
}

/// The pass, every `revocation.refresh`, over the Plane its composition gives.
pub struct Revocations {
    composition: Arc<Composition>,
    task: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl Revocations {
    pub fn new(composition: Arc<Composition>) -> Self {
        Self {
            composition,
            task: Mutex::new(None),
        }
    }
}

impl PlaneTask for Revocations {
    fn name(&self) -> &'static str {
        "audit-plane-revocations"
    }

    fn start<'a>(&'a self, context: &'a PlaneContext<'a>) -> BoxFuture<'a, anyhow::Result<()>> {
        Box::pin(async move {
            let Some(plane) = self.composition.plane(context) else {
                return Ok(());
            };
            let registrants = match Registrants::of(context) {
                Ok(registrants) => Arc::new(registrants),
                Err(error) => {
                    tracing::warn!(
                        event.name = "audit.revocations_unread",
                        component = COMPONENT,
                        error = %error,
                        "the Audit Plane cannot read the Authority Plane's revocations: no revoked \
                         Host's keys are reported"
                    );
                    return Ok(());
                }
            };
            let every = context.config().revocation_refresh();
            let task = tokio::spawn(async move {
                let mut ticks = tokio::time::interval(every);
                loop {
                    ticks.tick().await;
                    let (plane, registrants) = (Arc::clone(&plane), Arc::clone(&registrants));
                    let runtime = tokio::runtime::Handle::current();
                    let passed =
                        tokio::task::spawn_blocking(move || pass(&plane, &registrants, &runtime))
                            .await;
                    match passed {
                        Ok(Ok((0, 0))) => {}
                        Ok(Ok((revoked, reported))) => tracing::info!(
                            event.name = "audit.hosts_revoked",
                            component = COMPONENT,
                            revoked,
                            reported,
                            "revoked Hosts learnt from the Authority Plane, their keys reported"
                        ),
                        Ok(Err(error)) => tracing::warn!(
                            event.name = "audit.revocations_unread",
                            component = COMPONENT,
                            error = %error,
                            "the Authority Plane's revocations were not read: the next pass reads \
                             them again"
                        ),
                        Err(error) => tracing::warn!(
                            event.name = "audit.revocations_unread",
                            component = COMPONENT,
                            error = %error,
                            "the Authority Plane's revocations were not read: the next pass reads \
                             them again"
                        ),
                    }
                }
            });
            *self.task.lock().unwrap_or_else(PoisonError::into_inner) = Some(task);
            Ok(())
        })
    }

    fn stop<'a>(&'a self, _context: &'a PlaneContext<'a>) -> BoxFuture<'a, anyhow::Result<()>> {
        Box::pin(async move {
            if let Some(task) = self
                .task
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take()
            {
                task.abort();
            }
            Ok(())
        })
    }
}
