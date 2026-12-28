// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The REST binding of the Inventory Plane: `/inventory/v1/…`, each route one call into the
//! facade, under the caller's token.

use std::sync::Arc;

use axum::extract::{Path, RawQuery, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde::Serialize;

use permguard_core::{ApiError, Disclosure, ErrorClass, codes};
use permguard_host::blocking::Blocking;
use permguard_inventory_plane::{Inventory, Refusal};
use permguard_transport::ActorOf;

use crate::wire;

/// The partition, by region, cluster, Host and space.
pub const PARTITION_PATH: &str = "/inventory/v1/partition";
/// The infrastructure serving one tenant.
pub const TENANTS_PATH: &str = "/inventory/v1/tenants";
/// One Host.
pub const HOSTS_PATH: &str = "/inventory/v1/hosts";

#[derive(Clone)]
pub(crate) struct Served {
    pub(crate) inventory: Arc<Inventory>,
    pub(crate) disclosure: Disclosure,
    /// The Inventory Plane's store pool, its reads run in (req5 P8).
    pub(crate) pool: Blocking,
}

/// The routes of the Inventory Plane's API.
pub(crate) fn routes(served: Served) -> Router {
    Router::new()
        .route(PARTITION_PATH, get(partition))
        .route(&format!("{TENANTS_PATH}/{{tenant}}"), get(tenant))
        .route(&format!("{HOSTS_PATH}/{{host_id}}"), get(host))
        .with_state(served)
}

fn answer<T: Serialize>(served: &Served, result: Result<T, Refusal>) -> Response {
    match result {
        Ok(value) => (StatusCode::OK, Json(value)).into_response(),
        Err(refusal) => wire::http_refusal(&refusal, served.disclosure),
    }
}

/// Runs a read off the async workers, in the plane's store pool: the store is read from the
/// volume or the database. A full pool sheds it, `overloaded` (503).
async fn blocking<T: Send + 'static>(
    served: &Served,
    call: impl FnOnce(&Inventory) -> Result<T, Refusal> + Send + 'static,
) -> Result<T, Refusal> {
    served
        .pool
        .call(
            permguard_inventory_plane::COMPONENT,
            &served.inventory,
            call,
        )
        .await
}

/// `?region=…`, the one member the partition's query takes: a region is a segment of an
/// identifier, so it is never encoded; anything else is refused.
fn region(query: Option<&str>) -> Result<Option<String>, Refusal> {
    let Some(query) = query.filter(|query| !query.is_empty()) else {
        return Ok(None);
    };
    match query.split_once('=') {
        Some(("region", region)) if !region.contains(['&', '%', '+']) => {
            Ok(Some(region.to_owned()))
        }
        _ => Err(Refusal::Api(ApiError::new(
            ErrorClass::Validation,
            codes::common::INVALID_ARGUMENT,
            "the query names `region` at most, once",
        ))),
    }
}

/// `GET /inventory/v1/partition[?region=…]`.
async fn partition(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    RawQuery(query): RawQuery,
) -> Response {
    let region = match region(query.as_deref()) {
        Ok(region) => region,
        Err(refusal) => return wire::http_refusal(&refusal, served.disclosure),
    };
    let result = blocking(&served, move |inventory| {
        inventory.partition(&actor, region.as_deref())
    })
    .await;
    answer(&served, result)
}

/// `GET /inventory/v1/tenants/{tenant}`.
async fn tenant(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    Path(tenant): Path<String>,
) -> Response {
    let result = blocking(&served, move |inventory| inventory.tenant(&actor, &tenant)).await;
    answer(&served, result)
}

/// `GET /inventory/v1/hosts/{host_id}`.
async fn host(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    Path(host_id): Path<String>,
) -> Response {
    let result = blocking(&served, move |inventory| inventory.host(&actor, &host_id)).await;
    answer(&served, result)
}
