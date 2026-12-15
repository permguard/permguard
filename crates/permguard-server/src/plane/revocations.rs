// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Authority Plane's revocations, read by a coordinating Plane of this process with its own
//! token, every `revocation.refresh` (`req1-iam-community.md` Revocation: Host compromised, Key of
//! a replica revoked; the bounds `revocation.refresh` and `revocation.max_staleness`).
//!
//! ```text
//! every revocation.refresh, the coordinating Plane's own token toward the Authority Plane:
//!   the calls made, again at each tick until they are (the anchor, the platform record)
//!   GET /authority/v1/revocations, every page ─▶ the Hosts and the keys revoked
//!   the Plane applies them, and records the read ─▶ fresh for revocation.max_staleness
//! a tick that fails ─▶ logged; past revocation.max_staleness the Plane is degraded and refuses
//!                      every write it cannot prove is not a revoked Host's or key's
//! ```
//!
//! One pass for every coordinator that reads the list: the Audit Plane, the Inventory Plane, a
//! Control Plane. What it does with what it read is the Plane's ([`Learning`]); the rule that
//! bounds how long it may go without is `permguard_host`'s
//! (`membership::registration::revocations`).

use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use permguard_core::authz::Principal;
use permguard_core::identifier::Identifier;
use permguard_host::membership::registration::revocations::Revoked;

use super::in_process::{Authority, Parts, Registrants};

/// The revocations' path at the Authority Plane.
const REVOCATIONS: &str = "/authority/v1/revocations";
/// The most revocations one page asks for.
const PAGE: usize = 1000;

/// Every page of the revocations `authority` lists to the caller: the Hosts revoked and, when the
/// caller reads them, the keys. An item that does not read fails the read, so nothing is taken as
/// known that was not.
pub fn read(authority: &Authority) -> Result<Revoked, String> {
    let mut revoked = Revoked::default();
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
            match revocation["revoked"].as_str() {
                Some("host") => {
                    let identifier = revocation["identifier"]
                        .as_str()
                        .ok_or("a Host revoked names no identifier")?;
                    revoked
                        .hosts
                        .push(Identifier::parse(identifier).map_err(|error| {
                            format!("a Host revoked, `{identifier}`, does not read: {error}")
                        })?);
                }
                Some("key") => revoked.keys.push(
                    revocation["thumbprint"]
                        .as_str()
                        .ok_or("a key revoked names no thumbprint")?
                        .to_owned(),
                ),
                other => return Err(format!("a revocation of no kind read here: {other:?}")),
            }
        }
        match page["next_page_token"].as_str() {
            Some(next) if !next.is_empty() && next != page_token => page_token = next.to_owned(),
            _ => return Ok(revoked),
        }
    }
}

/// What a coordinating Plane does with the revocations it read.
pub trait Learning: Send + Sync + 'static {
    /// The Plane's own identifier: what it reads as.
    fn identifier(&self) -> &Identifier;

    /// Applies `revoked`, read whole now from `authority`, as `initiator`, on `runtime`: answers
    /// what changed, for the log, `None` when nothing did.
    fn learn(
        &self,
        revoked: &Revoked,
        authority: &Authority,
        initiator: &Principal,
        runtime: &tokio::runtime::Handle,
    ) -> Result<Option<String>, String>;

    /// Whether the Plane is degraded now, its revocations read too long ago.
    fn degraded(&self) -> bool;
}

/// One tick: the calls made, if not yet, the revocations read and applied.
fn tick(
    parts: &Parts,
    registrants: &Mutex<Option<Registrants>>,
    plane: &dyn Learning,
    runtime: &tokio::runtime::Handle,
) -> Result<Option<String>, String> {
    let mut made = registrants.lock().unwrap_or_else(PoisonError::into_inner);
    if made.is_none() {
        *made = Some(Registrants::made(parts)?);
    }
    let Some(registrants) = made.as_ref() else {
        return Err("the calls toward the Authority Plane are not made".to_owned());
    };
    let authority = registrants.authority(plane.identifier())?;
    let revoked = read(&authority)?;
    // The Plane acts as itself, vouched for by the Authority Plane it reads.
    let initiator =
        Principal::identified(authority.identifier.to_string(), plane.identifier().clone());
    plane.learn(&revoked, &authority, &initiator, runtime)
}

/// The pass of `plane`, every `every`, its calls made from `parts`: stopped when dropped.
pub struct Watching(tokio::task::JoinHandle<()>);

impl Drop for Watching {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Starts the pass: at once, then every `every`, each tick in its own blocking task; `component`
/// names it in the log.
pub fn watch(
    parts: Parts,
    plane: Arc<dyn Learning>,
    every: Duration,
    component: &'static str,
) -> Watching {
    let registrants = Arc::new(Mutex::new(None));
    let parts = Arc::new(parts);
    Watching(tokio::spawn(async move {
        let mut ticks = tokio::time::interval(every);
        ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            ticks.tick().await;
            let (parts, registrants, plane) = (
                Arc::clone(&parts),
                Arc::clone(&registrants),
                Arc::clone(&plane),
            );
            let runtime = tokio::runtime::Handle::current();
            let ticked = tokio::task::spawn_blocking(move || {
                let answer = tick(&parts, &registrants, plane.as_ref(), &runtime);
                (answer, plane.degraded())
            })
            .await;
            match ticked {
                Ok((Ok(None), _)) => {}
                Ok((Ok(Some(learnt)), _)) => tracing::info!(
                    event.name = "revocations.learnt",
                    component,
                    learnt = %learnt,
                    "revocations learnt from the Authority Plane"
                ),
                Ok((Err(error), true)) => tracing::error!(
                    event.name = "revocations.degraded",
                    component,
                    error = %error,
                    "the Authority Plane's revocations have not been read within \
                     revocation.max_staleness: degraded, every write refused until a read succeeds"
                ),
                Ok((Err(error), false)) => tracing::warn!(
                    event.name = "revocations.unread",
                    component,
                    error = %error,
                    "the Authority Plane's revocations were not read: the next tick reads them \
                     again"
                ),
                Err(error) => tracing::warn!(
                    event.name = "revocations.unread",
                    component,
                    error = %error,
                    "the revocations' pass stopped: the next tick runs it again"
                ),
            }
        }
    }))
}
