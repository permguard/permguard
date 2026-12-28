// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The REST binding of the Audit Plane's reads (`contracts/openapi/audit.json`), each route one
//! call into the facade, under the caller's token; a restored Authority Plane's export under the
//! recovery principal's certificate alone (D-892).

use std::sync::Arc;

use axum::extract::{Extension, Path, RawQuery, State};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde::Serialize;

use permguard_audit_plane::reads::{QueryArgs, RecordsArgs};
use permguard_audit_plane::{AuditPlane, Refusal};
use permguard_core::{ApiError, Disclosure, ErrorClass, PeerIdentity, codes};
use permguard_host::blocking::Blocking;
use permguard_transport::ActorOf;

use crate::wire;

/// The tenant's trails.
pub const TRAILS_PATH: &str = "/audit/v1/tenants/{tenant}/trails";
/// One page of a trail.
pub const TRAIL_RECORDS_PATH: &str = "/audit/v1/tenants/{tenant}/trails/{trail}/records";
/// A whole trail.
pub const TRAIL_EXPORT_PATH: &str = "/audit/v1/tenants/{tenant}/trails/{trail}/export";
/// The query across a tenant's trails.
pub const RECORDS_PATH: &str = "/audit/v1/tenants/{tenant}/records";
/// The Hosts that ship here.
pub const HOSTS_PATH: &str = "/audit/v1/hosts";
/// One Host.
pub const HOST_PATH: &str = "/audit/v1/hosts/{host_id}";
/// A restored Authority Plane's export, read by the recovery principal's certificate (D-892).
pub const RECOVERY_PATH: &str = "/audit/v1/recovery/hosts/{host_id}";

#[derive(Clone)]
pub(crate) struct Served {
    pub(crate) plane: Arc<AuditPlane>,
    pub(crate) disclosure: Disclosure,
    /// The Audit Plane's store pool, its reads run in (req5 P8).
    pub(crate) pool: Blocking,
}

/// The routes of the Audit Plane's reads.
pub(crate) fn routes(served: Served) -> Router {
    Router::new()
        .route(TRAILS_PATH, get(trails))
        .route(TRAIL_RECORDS_PATH, get(trail_records))
        .route(TRAIL_EXPORT_PATH, get(export))
        .route(RECORDS_PATH, get(query))
        .route(HOSTS_PATH, get(hosts))
        .route(HOST_PATH, get(host))
        .route(RECOVERY_PATH, get(recovery))
        .with_state(served)
}

/// Runs `call` off the async workers, in the plane's store pool: a store may wait on its
/// database. A full pool sheds it, `overloaded` (503).
async fn read<T: Send + 'static>(
    served: &Served,
    call: impl FnOnce(&AuditPlane) -> Result<T, Refusal> + Send + 'static,
) -> Result<T, Refusal> {
    served
        .pool
        .call(permguard_audit_plane::COMPONENT, &served.plane, call)
        .await
}

/// [`read`], answered as JSON.
async fn answer<T: Serialize + Send + 'static>(
    served: &Served,
    call: impl FnOnce(&AuditPlane) -> Result<T, Refusal> + Send + 'static,
) -> Response {
    let answered = read(served, call).await;
    match answered {
        Ok(body) => Json(body).into_response(),
        Err(refusal) => wire::http_refusal(&refusal, served.disclosure),
    }
}

fn percent_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        match bytes[at] {
            b'+' => out.push(b' '),
            b'%' if at + 2 < bytes.len() => {
                match u8::from_str_radix(text.get(at + 1..at + 3).unwrap_or(""), 16) {
                    Ok(byte) => {
                        out.push(byte);
                        at += 2;
                    }
                    Err(_) => out.push(b'%'),
                }
            }
            byte => out.push(byte),
        }
        at += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The query's members, each of `names` at most once: another member, or one given twice, is
/// refused.
struct Members(Vec<Option<String>>);

impl Members {
    fn read(query: Option<&str>, names: &[&str]) -> Result<Self, Refusal> {
        let invalid = |why: String| {
            Refusal::Api(ApiError::new(
                ErrorClass::Validation,
                codes::common::INVALID_ARGUMENT,
                why,
            ))
        };
        let mut found = vec![None; names.len()];
        for pair in query
            .unwrap_or_default()
            .split('&')
            .filter(|pair| !pair.is_empty())
        {
            let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
            let Some(position) = names.iter().position(|wanted| *wanted == name) else {
                return Err(invalid(format!("`{name}` is not a parameter of this read")));
            };
            if found[position].is_some() {
                return Err(invalid(format!("`{name}` is given twice")));
            }
            found[position] = Some(percent_decode(value));
        }
        Ok(Self(found))
    }

    fn text(&self, at: usize) -> Option<String> {
        self.0[at].clone()
    }

    fn number<T: std::str::FromStr>(&self, at: usize, name: &str) -> Result<Option<T>, Refusal> {
        self.0[at]
            .as_deref()
            .map(|value| {
                value.parse().map_err(|_| {
                    Refusal::Api(ApiError::new(
                        ErrorClass::Validation,
                        codes::common::INVALID_ARGUMENT,
                        format!("`{name}` is a number, not `{value}`"),
                    ))
                })
            })
            .transpose()
    }
}

async fn trails(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    Path(tenant): Path<String>,
    RawQuery(query): RawQuery,
) -> Response {
    answer(&served, move |plane| {
        let found = Members::read(query.as_deref(), &["page_size", "page_token"])?;
        plane.trails(
            &actor,
            &tenant,
            found.number(0, "page_size")?,
            found.text(1).as_deref(),
        )
    })
    .await
}

async fn trail_records(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    Path((tenant, trail)): Path<(String, String)>,
    RawQuery(query): RawQuery,
) -> Response {
    answer(&served, move |plane| {
        let found = Members::read(query.as_deref(), &["zone", "from", "to", "cursor", "limit"])?;
        let args = RecordsArgs {
            zone: found.text(0),
            from: found.number(1, "from")?,
            to: found.number(2, "to")?,
            cursor: found.text(3),
            limit: found.number(4, "limit")?,
        };
        plane.trail_records(&actor, &tenant, &trail, &args)
    })
    .await
}

async fn export(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    Path((tenant, trail)): Path<(String, String)>,
) -> Response {
    answer(&served, move |plane| plane.export(&actor, &tenant, &trail)).await
}

async fn query(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    Path(tenant): Path<String>,
    RawQuery(query): RawQuery,
) -> Response {
    answer(&served, move |plane| {
        let found = Members::read(
            query.as_deref(),
            &[
                "host_id", "space", "zone", "class", "from", "to", "cursor", "limit",
            ],
        )?;
        let args = QueryArgs {
            host_id: found.text(0),
            space: found.text(1),
            zone: found.text(2),
            class: found.text(3),
            from: found.number(4, "from")?,
            to: found.number(5, "to")?,
            cursor: found.text(6),
            limit: found.number(7, "limit")?,
        };
        plane.query(&actor, &tenant, &args)
    })
    .await
}

async fn hosts(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    RawQuery(query): RawQuery,
) -> Response {
    answer(&served, move |plane| {
        let found = Members::read(query.as_deref(), &["page_size", "page_token"])?;
        plane.hosts(
            &actor,
            found.number(0, "page_size")?,
            found.text(1).as_deref(),
        )
    })
    .await
}

/// The export of the Authority Plane's space of `host_id`, to the recovery principal whose
/// certificate the connection proved, with no token; recorded before it is answered.
async fn recovery(
    State(served): State<Served>,
    shown: Option<Extension<Arc<PeerIdentity>>>,
    Path(host_id): Path<String>,
) -> Response {
    let fingerprint = shown.map(|Extension(peer)| peer.fingerprint().to_owned());
    let read = read(&served, move |plane| {
        let recovering = plane.recovering(fingerprint.as_deref(), &host_id)?;
        let export = plane.recovery_export(&recovering)?;
        Ok((recovering, export))
    })
    .await;
    let answered = match read {
        Ok((recovering, export)) => {
            // The record is a store write: in the plane's store pool (req5 P8).
            served
                .pool
                .call_to_end(
                    permguard_audit_plane::COMPONENT,
                    &served.plane,
                    move |plane| async move {
                        plane
                            .record_recovery(&recovering, &export)
                            .await
                            .map(|()| export)
                    },
                )
                .await
        }
        Err(refusal) => Err(refusal),
    };
    match answered {
        Ok(export) => Json(export).into_response(),
        Err(refusal) => wire::http_refusal(&refusal, served.disclosure),
    }
}

async fn host(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    Path(host_id): Path<String>,
) -> Response {
    answer(&served, move |plane| plane.host(&actor, &host_id)).await
}
